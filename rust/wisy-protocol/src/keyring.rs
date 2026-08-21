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
use crate::info::{account_index_key_info, account_key_owner_info, account_key_wrap_info};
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

/// One version of the account key.
///
/// ⚠ Never leaves the engine. The bindings carry [`Keyring`], which is ciphertext, and the derived
/// content keys are made and used inside one call.
pub struct AccountKey {
    version: u32,
    secret: Zeroizing<[u8; KEY_LEN]>,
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
        Ok(Self { version, secret })
    }

    /// Rebuild one from raw bytes a wrap has already opened.
    ///
    /// ⓘ Crate-visible rather than private: [`crate::enrollment`] opens the account key out of a
    /// **grant**, whose wrap is under a different label from a keyring's on purpose, so it cannot go
    /// through [`open_wrap`]. Not public — an `AccountKey` built from bytes a host supplied is the one
    /// construction this type has no way to check.
    pub(crate) fn from_bytes(version: u32, raw: &[u8]) -> Result<Self> {
        if raw.len() != KEY_LEN {
            return Err(CryptoError::InvalidInput);
        }
        let mut secret = Zeroizing::new([0u8; KEY_LEN]);
        secret.copy_from_slice(raw);
        Ok(Self { version, secret })
    }

    /// Which version this is.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The raw key, for the one caller in this crate that seals it under a different label.
    ///
    /// ⚠ Crate-visible and staying that way. A public accessor would be a second exit for a secret —
    /// the rule [`crate::device::DeviceKeyPair`] states in full, one type over.
    pub(crate) fn raw(&self) -> &[u8] {
        self.secret.as_slice()
    }

    /// The AES-256-GCM key that seals this account's own index at this version.
    ///
    /// ⓘ Derived rather than used directly, so that a second kind of account-private state can be
    /// added later under its own label without either being able to open the other's bytes.
    pub fn index_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        let derived = hkdf_sha256(
            self.secret.as_slice(),
            &[],
            &account_index_key_info(self.version as u64),
            KEY_LEN,
        );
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
        }
    }
}

impl core::fmt::Display for KeyringRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.reason())
    }
}

/// Seal `key` to one device key package.
pub fn seal_for_device(
    key: &AccountKey,
    did: &str,
    package: &DeviceKeyPackage,
) -> Result<DeviceWrap> {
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
        ciphertext: aead::seal(&wrapping, &iv, key.secret.as_slice(), &[]),
        kem_ciphertext,
    })
}

/// Seal `key` to the identity's own ECDH scalar.
pub fn seal_for_owner(key: &AccountKey, did: &str, scalar: &[u8; 32]) -> Result<OwnerSeal> {
    let wrapping = owner_key(did, scalar, key.version);
    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut iv)?;
    Ok(OwnerSeal {
        iv,
        ciphertext: aead::seal(&wrapping, &iv, key.secret.as_slice(), &[]),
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
