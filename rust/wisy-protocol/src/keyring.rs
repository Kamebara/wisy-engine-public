//! The account key: the one secret a device is given, and the one a revoke can take back.
//!
//! ⚡⚡ **A drawn key, because a derived one can never be withdrawn.** An account has private state of
//! its own — which channels it is in, which Space authority floors it has proved
//! ([`crate::self_index`]) — and until now that state was sealed under a key **derived from the
//! identity scalar**. That works perfectly for one person on one machine and is unusable the moment a
//! second device exists: handing a device the scalar hands it the account, and handing it the derived
//! key hands it something nobody can ever take back, because the key is a pure function of a seed that
//! never changes.
//!
//! ⇒ the state is sealed under a **32-byte key drawn from the CSPRNG**, carrying a version, and
//! published as a small set of wraps:
//!
//! - one **hybrid wrap per live device key** — ECDH ‖ ML-KEM to the exact halves that device's package
//!   names, so holding a device key is what opens it;
//! - one **owner seal** to the identity's own ECDH scalar, so an account whose devices are all gone is
//!   still an account and a DNA restore still finds its index.
//!
//! ⛔⛔ **Revoking a device is therefore a rotation, not a deletion.** A new version is drawn and
//! wrapped to everyone but the withdrawn device; from that moment every write is under the new key and
//! the old device's copy opens only what it had already read. That is the difference between a
//! withdrawal and a request — and it is the whole reason this module exists rather than the device
//! being handed [`crate::info::self_index_key_info`]'s output.
//!
//! ⚠⚠ **What a rotation does not do, said plainly.** It does not reach back. Values sealed under
//! version *n* stay sealed under version *n*, and a device that read them has read them; nothing here
//! claims otherwise, and a client that told a person *your old device can no longer see your channels*
//! would be describing the future only. What the rotation buys is that **every value written after it
//! is unreadable to the withdrawn device**, for ever, without asking that device for anything.
//!
//! ⚠ And it is not an epoch key. A channel's traffic is protected by [`crate::epoch`], whose wraps go
//! to device keys directly; the account key never touches one. The two are separate on purpose — a
//! device losing its account key still opens the channels it was wrapped for, and a device losing a
//! channel still finds its own index.
//!
//! ## ⚠⚠ It is published on its own, and unsigned, and both were decided rather than skipped
//!
//! The obvious home is the identity record, beside the device list it addresses — and it is the wrong
//! one twice over. A wrap is about 1.2 KB, so four devices put five kilobytes into the record **every
//! peer fetches to verify a member's coverage**, for a convenience none of them share; and putting it
//! there means a record-shape change and a version bump on the one structure the whole protocol reads.
//! ⇒ the keyring is the account's own record, fetched only by the account's own devices, and the
//! identity record and the device key package are **byte-for-byte what they already were**.
//!
//! ⇒ nothing signs it, and the property that stands in place of a signature is that **every wrap is
//! bound to the account and the version in its HKDF context**. A host can withhold a keyring or serve
//! an older one; it cannot produce one that opens to a key of its choosing, and neither withholding
//! nor replaying costs a secret. ⓘ That is the same bargain the sealed self-index already makes with
//! the server it sits on, one layer down.
//!
//! ## Version 0 is the identity scalar, and it is a real version
//!
//! Records written before this module exist are sealed under the derived key. They are readable
//! exactly as they were, selected by a **plaintext** `keyVersion` field on the record — a reader may
//! never have to guess which key a ciphertext wants, and the version cannot live inside the seal it
//! selects. ⓘ Every write moves a record onto the current version, so version 0 empties itself.

use crate::device::{DeviceKeyPackage, DeviceKeyPair};
use crate::info::{
    acceptance_checkpoint_info, account_authority_key_info, account_checkpoint_key_info,
    account_index_key_info, account_key_owner_info, account_key_wrap_info, self_index_key_info,
    space_authority_checkpoint_info,
};
use crate::wrap::hybrid_wrapping_key;
use wisy_crypto::aead::{self, KEY_LEN, NONCE_LEN};
use wisy_crypto::ecdh::EcdhKeyPair;
use wisy_crypto::error::{CryptoError, Result};
use wisy_crypto::kdf::hkdf_sha256;
use wisy_crypto::mlkem;
use wisy_crypto::random;
use zeroize::Zeroizing;

/// The version an account's state carries before it has ever had an account key.
///
/// ⚠ Not a sentinel for *absent*. It names a real, still-readable derivation — the identity-scalar
/// key — and a reader that treated it as "no key" would refuse the account's whole history.
pub const LEGACY_VERSION: u32 = 0;

/// The first drawn version.
pub const FIRST_VERSION: u32 = 1;

/// One version of the account key: the single answer to *what does this account seal its own private
/// state under*.
///
/// ⚡⚡ **Three kinds of state and one key, because they are one question.** The self-index, a
/// channel's acceptance checkpoint and a proved Space authority floor were three separate derivations
/// off the identity scalar; each is now a labelled derivation off this ([`Self::index_key`],
/// [`Self::checkpoint_key`], [`Self::authority_key`]). ⇒ a device given this key can keep all three,
/// and a revoke takes all three back in one act rather than in three that can disagree.
///
/// ⚠ Never leaves the engine. The bindings carry [`Keyring`], which is ciphertext, and the derived
/// content keys are made and used inside one call.
pub struct AccountKey {
    version: u32,
    secret: Secret,
}

/// Where a version's key material comes from.
///
/// ⚡⚡ **[`LEGACY_VERSION`] is not a missing key, it is a different derivation, and this is where that
/// stops being a comment.** Version 0's state is sealed under keys HKDF'd from the identity ECDH
/// scalar under the pre-keyring labels; every later version is a drawn secret under the versioned
/// ones. A caller never chooses between them — it holds an [`AccountKey`] and asks for the content key
/// it wants — so the one place the two shapes are distinguished is here, on the data.
///
/// ⛔ And the distinction has teeth: [`seal_for_device`] and [`seal_for_owner`] refuse a
/// [`Secret::Scalar`] outright. A scalar-derived key is a pure function of a seed that never changes,
/// so wrapping one to a device would publish something no revoke could ever take back — the exact
/// mistake this module was written to end.
enum Secret {
    /// Version 0: the identity's own ECDH scalar, feeding the pre-keyring labels.
    Scalar(Zeroizing<[u8; KEY_LEN]>),
    /// Version ≥ 1: a key drawn from the CSPRNG, feeding the versioned labels.
    Drawn(Zeroizing<[u8; KEY_LEN]>),
}

/// ⚠ Hand-written, and it prints the version alone. A derived `Debug` on a struct holding 32 secret
/// bytes is a log line waiting for the day somebody adds one — the same rule the engine's enrollment
/// proposal follows. There is deliberately no `PartialEq` either: comparing two account keys is
/// something a caller does through [`AccountKey::index_key`], where a mismatch is a fact about a
/// derivation rather than a byte-for-byte peek at a secret.
impl core::fmt::Debug for AccountKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AccountKey")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl AccountKey {
    /// Draw a fresh account key at `version`.
    pub fn generate(version: u32) -> Result<Self> {
        let mut secret = Zeroizing::new([0u8; KEY_LEN]);
        random::fill(secret.as_mut_slice())?;
        Ok(Self {
            version,
            secret: Secret::Drawn(secret),
        })
    }

    /// Version 0: the account key an identity has before it has ever published a keyring.
    ///
    /// ⓘ Takes the identity ECDH scalar, which only an engine built from the seed can produce — so
    /// this constructor is unreachable on a device by the same argument that makes the whole module
    /// necessary.
    pub fn legacy(scalar: &[u8; 32]) -> Self {
        let mut secret = Zeroizing::new([0u8; KEY_LEN]);
        secret.copy_from_slice(scalar);
        Self {
            version: LEGACY_VERSION,
            secret: Secret::Scalar(secret),
        }
    }

    /// Rebuild one from raw bytes a wrap has already opened.
    ///
    /// ⓘ Crate-visible rather than private: [`crate::enrollment`] opens the account key out of a
    /// **grant**, whose wrap is under a different label from a keyring's on purpose, so it cannot go
    /// through [`open_wrap`]. Not public — an `AccountKey` built from bytes a host supplied is the one
    /// construction this type has no way to check.
    ///
    /// ⚠ Always [`Secret::Drawn`]: bytes that came out of a wrap are by construction a key somebody
    /// drew and addressed, and a caller cannot reach the scalar shape through here.
    pub(crate) fn from_bytes(version: u32, raw: &[u8]) -> Result<Self> {
        if raw.len() != KEY_LEN {
            return Err(CryptoError::InvalidInput);
        }
        let mut secret = Zeroizing::new([0u8; KEY_LEN]);
        secret.copy_from_slice(raw);
        Ok(Self {
            version,
            secret: Secret::Drawn(secret),
        })
    }

    /// Which version this is.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Whether this key can be published to anybody — which version 0 cannot.
    ///
    /// ⚡ A question about the key rather than a flag on a call: a caller asking *may I address this*
    /// is asking whether it is a drawn secret, and the type is what knows.
    pub fn is_shareable(&self) -> bool {
        matches!(self.secret, Secret::Drawn(_))
    }

    /// The raw key, for the callers in this crate that seal it under a different label.
    ///
    /// ⛔ `None` for [`LEGACY_VERSION`], and that is the withdrawal rule in the type system: the
    /// scalar is a value no rotation can ever make unreadable, so nothing may put it in a wrap.
    ///
    /// ⚠ Crate-visible and staying that way. A public accessor would be a second exit for a secret —
    /// the rule [`crate::device::DeviceKeyPair`] states in full, one type over.
    pub(crate) fn shareable_raw(&self) -> Option<&[u8]> {
        match &self.secret {
            Secret::Drawn(bytes) => Some(bytes.as_slice()),
            Secret::Scalar(_) => None,
        }
    }

    /// The AES-256-GCM key that seals this account's own index at this version.
    ///
    /// ⓘ Derived rather than used directly, so that a second kind of account-private state can be
    /// added later under its own label without either being able to open the other's bytes.
    pub fn index_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        self.content_key(self_index_key_info, account_index_key_info)
    }

    /// The key a channel's acceptance checkpoint is sealed under at this version.
    pub fn checkpoint_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        self.content_key(acceptance_checkpoint_info, account_checkpoint_key_info)
    }

    /// The key a proved Space authority floor is sealed under at this version.
    pub fn authority_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        self.content_key(space_authority_checkpoint_info, account_authority_key_info)
    }

    /// One content key, under the label its version's shape calls for.
    ///
    /// ⚠⚠ **The legacy labels take no version and the drawn ones must.** Version 0 exists exactly once
    /// per account, so a number in its label would be a number that is always the same; every drawn
    /// version can be followed by another, so a value sealed under one must be unopenable under the
    /// next — otherwise a rotation would produce a new wrap around an unchanged content key and take
    /// nothing back.
    fn content_key(
        &self,
        legacy: fn() -> Vec<u8>,
        drawn: fn(u64) -> Vec<u8>,
    ) -> Zeroizing<[u8; KEY_LEN]> {
        let (secret, info) = match &self.secret {
            Secret::Scalar(scalar) => (scalar, legacy()),
            Secret::Drawn(key) => (key, drawn(self.version as u64)),
        };
        let derived = hkdf_sha256(secret.as_slice(), &[], &info, KEY_LEN);
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(derived.as_slice());
        key
    }
}

/// The account key sealed to one device key's public halves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceWrap {
    /// The device key package this is addressed to.
    pub key_id: String,
    /// Raw uncompressed SEC1 ephemeral ECDH public point.
    pub ephemeral_public: [u8; 65],
    /// AES-GCM nonce.
    pub iv: [u8; NONCE_LEN],
    /// AES-GCM `ciphertext ‖ tag` of the raw account key.
    pub ciphertext: Vec<u8>,
    /// ML-KEM ciphertext. ⚠ Never optional — a device key has both halves by construction, so an
    /// absent one can only mean somebody stripped it.
    pub kem_ciphertext: Vec<u8>,
}

/// The account key sealed to the identity's own scalar.
///
/// ⓘ No ephemeral point and no KEM ciphertext: this is a self-seal, not an agreement. There is no
/// second party to agree with, and inventing one would publish a wrap that looks like a delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerSeal {
    /// AES-GCM nonce.
    pub iv: [u8; NONCE_LEN],
    /// AES-GCM `ciphertext ‖ tag` of the raw account key.
    pub ciphertext: Vec<u8>,
}

/// Every published copy of one version of the account key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keyring {
    /// Which version these wraps carry.
    pub version: u32,
    /// The copy a DNA restore opens.
    pub owner: OwnerSeal,
    /// One copy per device key that was live when the version was drawn.
    pub devices: Vec<DeviceWrap>,
}

/// Why a keyring, or a wrap in one, is not usable.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyringRefusal {
    /// The keyring lists no wrap addressed to this device key.
    ///
    /// ⚡ The ordinary shape of a withdrawal seen from the withdrawn device: nothing is wrong with the
    /// bytes, the account simply stopped addressing it.
    NotAddressed,
    /// A wrap addressed to this device does not open with its keys.
    DoesNotOpen,
    /// The same device key is addressed twice.
    ///
    /// ⚠ Refused rather than resolved: two ciphertexts for one recipient is a statement whose author
    /// disagreed with itself, and picking one is picking which of two accounts this is.
    DuplicateRecipient,
    /// A version this build has no derivation for.
    UnknownVersion,
    /// The keyring offered is older than one this reader has already established as current.
    ///
    /// ⛔⛔ **The whole of the rollback defence, and it is a refusal rather than a preference.** A
    /// keyring is unsigned, so a host cannot forge one — but it can serve *an older real one*, and an
    /// older one is addressed to a device the account has since withdrawn. A reader that took it would
    /// seal everything it wrote next under a key the withdrawn device holds, which is the revoke
    /// undone by whoever stores the bytes.
    RolledBack,
}

impl KeyringRefusal {
    /// The same objection as a fixed, secret-free sentence a binding can hand a host.
    pub fn reason(&self) -> &'static str {
        match self {
            KeyringRefusal::NotAddressed => "this account no longer addresses this device",
            KeyringRefusal::DoesNotOpen => "that key does not open with this device's keys",
            KeyringRefusal::DuplicateRecipient => {
                "the account addresses one device twice, which nobody can resolve"
            }
            KeyringRefusal::UnknownVersion => {
                "that account key is a version this build cannot read"
            }
            KeyringRefusal::RolledBack => {
                "this account has published a newer key than the one being offered, so the offered \
                 one is out of date"
            }
        }
    }
}

/// The account key version this account's **own signed record** says its private state is at.
///
/// ⚡⚡ **The keyring is unsigned and this is what stands behind it.** The version — four bytes, not a
/// wrap — travels on the identity record, which is signed, CAS-swapped and monotonic in
/// `identity_seq`. So the ordering nobody can forge and nobody can withhold their way around is the
/// record's, and the keyring is only ever *material* for a version the account has already stated.
///
/// ⓘ `None` is [`LEGACY_VERSION`], and truthfully: a record written before this field existed is a
/// record of an account whose state is sealed under the identity scalar.
pub fn stated_version(record_key_version: Option<u32>) -> u32 {
    record_key_version.unwrap_or(LEGACY_VERSION)
}

/// Whether a keyring may be taken up by a reader that has already established `floor`.
///
/// ⚡ **Ahead is accepted, behind is refused, and the asymmetry is the publish order.** A rotation
/// writes the keyring *first* and the record second, because a record naming a version whose material
/// does not exist yet is a window in which every device is locked out. ⇒ between the two writes an
/// honest reader legitimately meets `keyring.version > floor`, and taking it is safe: a host cannot
/// forge a keyring, so a higher version is one this account really published.
///
/// ⛔ Below the floor there is no such reading. The floor is the maximum of what the account's signed
/// record states, what a device's own grant carried, and what this session has already accepted — each
/// of which is a positive statement by the account. A keyring under any of them is stale material,
/// whether it got there by a slow mirror or by a host choosing which one to serve, and the two are not
/// distinguishable from here.
pub fn check_currentness(
    keyring: &Keyring,
    floor: u32,
) -> core::result::Result<(), KeyringRefusal> {
    if keyring.version < floor {
        return Err(KeyringRefusal::RolledBack);
    }
    Ok(())
}

impl core::fmt::Display for KeyringRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.reason())
    }
}

/// Seal `key` to one device key package.
///
/// ⛔ Refuses [`LEGACY_VERSION`] with [`CryptoError::InvalidInput`]: the scalar-derived key cannot be
/// withdrawn from anybody who has held it, so there is no such thing as addressing it *to* somebody.
/// ⓘ Unreachable through the engine, which either opens a drawn key out of a published keyring or
/// draws the first one — this is the type saying so rather than a comment saying so.
pub fn seal_for_device(
    key: &AccountKey,
    did: &str,
    package: &DeviceKeyPackage,
) -> Result<DeviceWrap> {
    let raw = key.shareable_raw().ok_or(CryptoError::InvalidInput)?;
    let ephemeral = EcdhKeyPair::generate()?;
    let ecdh_shared = ephemeral.diffie_hellman(&package.ecdh_public)?;
    let (kem_ciphertext, kem_shared) = mlkem::encapsulate(&package.mlkem_public)?;

    let info = account_key_wrap_info(did, &package.key_id, key.version as u64);
    let wrapping = hybrid_wrapping_key(ecdh_shared.as_slice(), Some(kem_shared.as_slice()), &info);

    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut iv)?;
    Ok(DeviceWrap {
        key_id: package.key_id.clone(),
        ephemeral_public: ephemeral.public_raw(),
        iv,
        ciphertext: aead::seal(&wrapping, &iv, raw, &[]),
        kem_ciphertext,
    })
}

/// Seal `key` to the identity's own ECDH scalar.
///
/// ⛔ Refuses [`LEGACY_VERSION`] for [`seal_for_device`]'s reason, and here it would also be circular:
/// sealing the scalar under a key derived from the scalar.
pub fn seal_for_owner(key: &AccountKey, did: &str, scalar: &[u8; 32]) -> Result<OwnerSeal> {
    let raw = key.shareable_raw().ok_or(CryptoError::InvalidInput)?;
    let wrapping = owner_key(did, scalar, key.version);
    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut iv)?;
    Ok(OwnerSeal {
        iv,
        ciphertext: aead::seal(&wrapping, &iv, raw, &[]),
    })
}

/// Open the account key with this device's own key pair.
///
/// ⚠ `key_id` is the id of the package **this device holds**, not one read off the keyring. A device
/// that let the keyring name its own recipient would open whichever wrap it was handed.
pub fn open_for_device(
    staged: &DeviceKeyPair,
    did: &str,
    key_id: &str,
    keyring: &Keyring,
) -> core::result::Result<AccountKey, KeyringRefusal> {
    let mut matching = keyring.devices.iter().filter(|w| w.key_id == key_id);
    let wrap = matching.next().ok_or(KeyringRefusal::NotAddressed)?;
    if matching.next().is_some() {
        return Err(KeyringRefusal::DuplicateRecipient);
    }
    open_wrap(staged, did, key_id, keyring.version, wrap)
}

/// The wrap arithmetic on its own, for a caller already holding the one wrap it means.
///
/// ⓘ Public because the enrollment ceremony hands a device its first wrap **before** it can read a
/// published keyring — a device that is not yet in the record cannot look itself up in it.
pub fn open_wrap(
    staged: &DeviceKeyPair,
    did: &str,
    key_id: &str,
    version: u32,
    wrap: &DeviceWrap,
) -> core::result::Result<AccountKey, KeyringRefusal> {
    let ecdh_shared = staged
        .agree(&wrap.ephemeral_public)
        .map_err(|_| KeyringRefusal::DoesNotOpen)?;
    let kem_shared = staged
        .decapsulate(&wrap.kem_ciphertext)
        .map_err(|_| KeyringRefusal::DoesNotOpen)?;

    let info = account_key_wrap_info(did, key_id, version as u64);
    let wrapping = hybrid_wrapping_key(ecdh_shared.as_slice(), Some(kem_shared.as_slice()), &info);
    let raw = Zeroizing::new(
        aead::open(&wrapping, &wrap.iv, &wrap.ciphertext, &[])
            .map_err(|_| KeyringRefusal::DoesNotOpen)?,
    );
    AccountKey::from_bytes(version, &raw).map_err(|_| KeyringRefusal::DoesNotOpen)
}

/// Open the account key with the identity's own scalar — the path a DNA restore takes.
pub fn open_for_owner(
    did: &str,
    scalar: &[u8; 32],
    keyring: &Keyring,
) -> core::result::Result<AccountKey, KeyringRefusal> {
    let wrapping = owner_key(did, scalar, keyring.version);
    let raw = Zeroizing::new(
        aead::open(&wrapping, &keyring.owner.iv, &keyring.owner.ciphertext, &[])
            .map_err(|_| KeyringRefusal::DoesNotOpen)?,
    );
    AccountKey::from_bytes(keyring.version, &raw).map_err(|_| KeyringRefusal::DoesNotOpen)
}

/// Address the key a caller already holds to a new set of recipients, at the **same** version.
///
/// ⚡ Taking a device *in* needs no new key: an arriving device has nothing to un-learn, and drawing
/// one would cost every other device a re-read for nothing. ⓘ Whether a call is this one or
/// [`rotate`] is derived from whether the set lost anybody — see `Engine::address_account_key`, where
/// that single rule lives.
pub fn readdress(
    did: &str,
    scalar: &[u8; 32],
    key: &AccountKey,
    recipients: &[DeviceKeyPackage],
) -> Result<Keyring> {
    Ok(Keyring {
        version: key.version,
        owner: seal_for_owner(key, did, scalar)?,
        devices: recipients
            .iter()
            .map(|p| seal_for_device(key, did, p))
            .collect::<Result<Vec<_>>>()?,
    })
}

/// Draw the next version and address it to `recipients` and to the owner.
///
/// ⚡⚡ **The whole of a revoke's effect on account-private state is which packages are in
/// `recipients`.** There is no subtraction step and no tombstone: a version is defined by who it was
/// wrapped for, so leaving a device out *is* the withdrawal. ⓘ Callers pass the live set from the
/// record they are about to publish, which is the same list the epoch minter is obliged to wrap for —
/// one source, so a device cannot be current for traffic and stale for its own index.
pub fn rotate(
    did: &str,
    scalar: &[u8; 32],
    previous_version: u32,
    recipients: &[DeviceKeyPackage],
) -> Result<(AccountKey, Keyring)> {
    let key = AccountKey::generate(previous_version.saturating_add(1).max(FIRST_VERSION))?;
    let keyring = Keyring {
        version: key.version,
        owner: seal_for_owner(&key, did, scalar)?,
        devices: recipients
            .iter()
            .map(|p| seal_for_device(&key, did, p))
            .collect::<Result<Vec<_>>>()?,
    };
    Ok((key, keyring))
}

fn owner_key(did: &str, scalar: &[u8; 32], version: u32) -> Zeroizing<[u8; KEY_LEN]> {
    let derived = hkdf_sha256(
        scalar,
        &[],
        &account_key_owner_info(did, version as u64),
        KEY_LEN,
    );
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(derived.as_slice());
    key
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::package_over;
    use crate::identity::Identity;

    const T0: u64 = 1_721_800_000_000;
    const DID: &str = "did:plc:alice";

    fn account() -> Identity {
        Identity::from_seed(&[5u8; 32]).unwrap()
    }

    fn device(me: &Identity, device_id: &str) -> (DeviceKeyPair, DeviceKeyPackage) {
        let (pair, _) = DeviceKeyPair::generate().unwrap();
        let (ecdh, mlkem, signing) = (
            pair.ecdh_public(),
            pair.mlkem_public(),
            pair.signing_public(),
        );
        let pkg = package_over(me.signing(), DID, device_id, &ecdh, &mlkem, &signing, T0);
        (pair, pkg)
    }

    #[test]
    fn every_addressed_device_and_the_owner_reach_the_same_key() {
        let me = account();
        let scalar = me.ecdh().scalar_bytes();
        let (laptop_pair, laptop) = device(&me, "laptop");
        let (phone_pair, phone) = device(&me, "phone");

        let (key, keyring) = rotate(
            DID,
            &scalar,
            LEGACY_VERSION,
            &[laptop.clone(), phone.clone()],
        )
        .unwrap();
        assert_eq!(key.version(), FIRST_VERSION);

        let by_laptop = open_for_device(&laptop_pair, DID, &laptop.key_id, &keyring).unwrap();
        let by_phone = open_for_device(&phone_pair, DID, &phone.key_id, &keyring).unwrap();
        let by_owner = open_for_owner(DID, &scalar, &keyring).unwrap();

        // ⓘ Compared through the derived content key rather than the secret, which never leaves.
        assert_eq!(*key.index_key(), *by_laptop.index_key());
        assert_eq!(*key.index_key(), *by_phone.index_key());
        assert_eq!(*key.index_key(), *by_owner.index_key());
    }

    #[test]
    fn a_device_left_out_of_the_next_version_cannot_reach_it() {
        // ⛔⛔ The revoke, in one assertion. The withdrawn device's keys are unchanged and perfectly
        // valid; what changed is that nothing is addressed to them any more.
        let me = account();
        let scalar = me.ecdh().scalar_bytes();
        let (laptop_pair, laptop) = device(&me, "laptop");
        let (phone_pair, phone) = device(&me, "phone");

        let (v1, first) = rotate(
            DID,
            &scalar,
            LEGACY_VERSION,
            &[laptop.clone(), phone.clone()],
        )
        .unwrap();
        assert!(open_for_device(&phone_pair, DID, &phone.key_id, &first).is_ok());

        let (v2, second) =
            rotate(DID, &scalar, v1.version(), std::slice::from_ref(&laptop)).unwrap();
        assert_eq!(v2.version(), 2);
        assert_eq!(
            open_for_device(&phone_pair, DID, &phone.key_id, &second).unwrap_err(),
            KeyringRefusal::NotAddressed
        );
        // ⚠ And the device that stayed is not disturbed by its neighbour's withdrawal.
        let carried = open_for_device(&laptop_pair, DID, &laptop.key_id, &second).unwrap();
        assert_eq!(*carried.index_key(), *v2.index_key());
        // ⚠⚠ The rotation does not reach back, and this asserts the honest half of the claim: what the
        // withdrawn device had already opened stays open. Only what comes next is beyond it.
        assert!(open_for_device(&phone_pair, DID, &phone.key_id, &first).is_ok());
    }

    #[test]
    fn a_new_version_is_a_new_key_and_opens_none_of_the_old_bytes() {
        let me = account();
        let scalar = me.ecdh().scalar_bytes();
        let (_, laptop) = device(&me, "laptop");

        let (v1, _) = rotate(DID, &scalar, LEGACY_VERSION, std::slice::from_ref(&laptop)).unwrap();
        let (v2, _) = rotate(DID, &scalar, v1.version(), std::slice::from_ref(&laptop)).unwrap();
        assert_ne!(*v1.index_key(), *v2.index_key());
    }

    #[test]
    fn a_wrap_addressed_to_another_device_does_not_open_here() {
        let me = account();
        let scalar = me.ecdh().scalar_bytes();
        let (laptop_pair, laptop) = device(&me, "laptop");
        let (_, phone) = device(&me, "phone");
        let (_, keyring) = rotate(DID, &scalar, LEGACY_VERSION, &[laptop, phone.clone()]).unwrap();

        // ⚡ The laptop's pair against the phone's wrap: the id says one device, the private halves
        // say another, and the AEAD is what settles it.
        assert_eq!(
            open_for_device(&laptop_pair, DID, &phone.key_id, &keyring).unwrap_err(),
            KeyringRefusal::DoesNotOpen
        );
    }

    #[test]
    fn another_account_cannot_open_the_owner_seal() {
        let me = account();
        let stranger = Identity::from_seed(&[9u8; 32]).unwrap();
        let (_, keyring) = rotate(DID, &me.ecdh().scalar_bytes(), LEGACY_VERSION, &[]).unwrap();
        assert_eq!(
            open_for_owner(DID, &stranger.ecdh().scalar_bytes(), &keyring).unwrap_err(),
            KeyringRefusal::DoesNotOpen
        );
    }

    #[test]
    fn a_substituted_keyring_cannot_hand_a_device_the_wrong_key() {
        // ⚠⚠ The keyring is published **unsigned**, so this is the property that has to hold instead.
        // Every wrap is bound to the account and the version in its HKDF context, so a host serving
        // somebody else's keyring — or this account's under a relabelled version — produces bytes that
        // do not open. ⇒ a host can withhold a keyring or serve an old one; it cannot forge one, and
        // neither of those costs a secret.
        let me = account();
        let scalar = me.ecdh().scalar_bytes();
        let (laptop_pair, laptop) = device(&me, "laptop");
        let (_, keyring) =
            rotate(DID, &scalar, LEGACY_VERSION, std::slice::from_ref(&laptop)).unwrap();

        let mut relabelled = keyring.clone();
        relabelled.version += 1;
        assert_eq!(
            open_for_device(&laptop_pair, DID, &laptop.key_id, &relabelled).unwrap_err(),
            KeyringRefusal::DoesNotOpen
        );

        let mut edited = keyring;
        edited.devices[0].ciphertext[0] ^= 0x01;
        assert_eq!(
            open_for_device(&laptop_pair, DID, &laptop.key_id, &edited).unwrap_err(),
            KeyringRefusal::DoesNotOpen
        );
    }

    #[test]
    fn version_zero_is_the_identity_scalar_and_nothing_may_address_it() {
        // ⛔⛔ The rule the whole module rests on, asserted rather than commented: a key that is a pure
        // function of a seed which never changes cannot be given to anybody, because there is no later
        // act that takes it back.
        let me = account();
        let scalar = me.ecdh().scalar_bytes();
        let (_, laptop) = device(&me, "laptop");
        let legacy = AccountKey::legacy(&scalar);

        assert_eq!(legacy.version(), LEGACY_VERSION);
        assert!(!legacy.is_shareable());
        assert!(seal_for_device(&legacy, DID, &laptop).is_err());
        assert!(seal_for_owner(&legacy, DID, &scalar).is_err());
        assert!(readdress(DID, &scalar, &legacy, std::slice::from_ref(&laptop)).is_err());
    }

    #[test]
    fn version_zero_derives_the_keys_the_pre_keyring_records_were_sealed_under() {
        // ⚠⚠ Not a compatibility nicety — every self-index, checkpoint and floor written before this
        // module existed is at version 0, and a build that derived something else for it would read
        // an account's whole history as unopenable.
        use wisy_crypto::kdf::hkdf_sha256;
        let scalar = account().ecdh().scalar_bytes();
        let legacy = AccountKey::legacy(&scalar);
        let expect = |info: Vec<u8>| hkdf_sha256(scalar.as_slice(), &[], &info, KEY_LEN);

        assert_eq!(
            legacy.index_key().as_slice(),
            expect(self_index_key_info()).as_slice()
        );
        assert_eq!(
            legacy.checkpoint_key().as_slice(),
            expect(acceptance_checkpoint_info()).as_slice()
        );
        assert_eq!(
            legacy.authority_key().as_slice(),
            expect(space_authority_checkpoint_info()).as_slice()
        );
    }

    #[test]
    fn one_key_answers_three_kinds_of_state_and_never_confuses_two() {
        // ⚡ The reason all three hang off one key: a device is given the account's private state, not
        // three unrelated permissions. ⚠ And the labels are what keep them three — a checkpoint opened
        // as an authority floor would raise a floor nobody proved.
        let me = account();
        let (_, laptop) = device(&me, "laptop");
        let (key, _) = rotate(
            DID,
            &me.ecdh().scalar_bytes(),
            LEGACY_VERSION,
            std::slice::from_ref(&laptop),
        )
        .unwrap();

        let index = key.index_key();
        let checkpoint = key.checkpoint_key();
        let authority = key.authority_key();
        assert_ne!(*index, *checkpoint);
        assert_ne!(*index, *authority);
        assert_ne!(*checkpoint, *authority);
    }

    #[test]
    fn every_content_key_moves_when_the_version_does() {
        // ⛔ The revoke reaching all three, in one assertion. A rotation that changed the index key and
        // left the checkpoint key alone would leave a withdrawn device reading the chains it walked.
        let me = account();
        let scalar = me.ecdh().scalar_bytes();
        let (_, laptop) = device(&me, "laptop");
        let (v1, _) = rotate(DID, &scalar, LEGACY_VERSION, std::slice::from_ref(&laptop)).unwrap();
        let (v2, _) = rotate(DID, &scalar, v1.version(), std::slice::from_ref(&laptop)).unwrap();

        assert_ne!(*v1.index_key(), *v2.index_key());
        assert_ne!(*v1.checkpoint_key(), *v2.checkpoint_key());
        assert_ne!(*v1.authority_key(), *v2.authority_key());
    }

    #[test]
    fn a_keyring_older_than_what_the_account_has_stated_is_refused() {
        // ⛔⛔ The rollback, and the reason the version rides on the signed identity record: the
        // keyring itself cannot say it is current, because an old one says the same thing just as
        // convincingly.
        let me = account();
        let scalar = me.ecdh().scalar_bytes();
        let (_, laptop) = device(&me, "laptop");
        let (_, phone) = device(&me, "phone");
        let (v1, first) = rotate(DID, &scalar, LEGACY_VERSION, &[laptop.clone(), phone]).unwrap();
        let (_, second) =
            rotate(DID, &scalar, v1.version(), std::slice::from_ref(&laptop)).unwrap();

        // The record the account signed after the revoke states version 2.
        let floor = stated_version(Some(second.version));
        assert_eq!(check_currentness(&second, floor), Ok(()));
        assert_eq!(
            check_currentness(&first, floor),
            Err(KeyringRefusal::RolledBack)
        );
        // ⚠ And ahead of the record is accepted: a rotation publishes the material first, so an honest
        // reader meets exactly this between the two writes.
        assert_eq!(check_currentness(&second, stated_version(Some(1))), Ok(()));
        // ⓘ A record with no version at all is an account that has never had a keyring.
        assert_eq!(stated_version(None), LEGACY_VERSION);
    }

    #[test]
    fn one_device_addressed_twice_is_refused_rather_than_resolved() {
        let me = account();
        let scalar = me.ecdh().scalar_bytes();
        let (laptop_pair, laptop) = device(&me, "laptop");
        let (_, mut keyring) =
            rotate(DID, &scalar, LEGACY_VERSION, std::slice::from_ref(&laptop)).unwrap();
        let doubled = keyring.devices[0].clone();
        keyring.devices.push(doubled);

        assert_eq!(
            open_for_device(&laptop_pair, DID, &laptop.key_id, &keyring).unwrap_err(),
            KeyringRefusal::DuplicateRecipient
        );
    }
}
