//! What an engine may sign with, and therefore what it is.
//!
//! ⚡⚡ **Two kinds of engine, one type, and the difference is which private keys are in it.** An
//! engine built from the `identitySeed` holds the account: it can sign the identity record, mint
//! device packages, found Spaces and open its own DNA. An engine built on an **endorsed device** holds
//! that device's own pair and one wrap of the account key, and nothing else — no identity signing
//! seed, no identity ECDH scalar, no vault seed, no other device's private half.
//!
//! ## ⛔⛔ The enforcement is that the keys are not there, not that a check refuses
//!
//! [`SessionAuthority::account`] is the **only** route from an [`Engine`] to an [`Identity`], and it returns a
//! [`Result`]. There is no infallible accessor, so a surface that needs the account's own signing key
//! cannot be written without acknowledging that it might not exist — which is the difference between a
//! rule and a reminder. ⓘ [`Engine::acting`] is infallible and hands back a [`Signer`], which is
//! whichever key this engine legitimately signs *delegated* artefacts with.
//!
//! ⇒ the ⛔ column of [`wisy_protocol::delegation`]'s table is not re-implemented here as a list of
//! forbidden operations. It is the set of call sites that reach for [`SessionAuthority::account`], and a
//! device-scoped engine refuses every one of them for one reason: it does not have the key.
//!
//! ## ⚠ What a device *does* know about the account, and why that is public
//!
//! A device carries the account's identity **public** halves, read off the record it verified during
//! enrollment. That is enough to answer [`Engine::fingerprints`] and [`Engine::shadow_seal`] — both are
//! functions of public keys and the DID — so a device shows the same Shadow Seal the account does, and
//! a person comparing one out of band compares the account rather than the machine.
//!
//! ⓘ It is not enough to *forge* anything: the fingerprint is a hash of published values, and the
//! signature over the record it appears on is the identity key's.

use super::*;

use wisy_crypto::sign::Ed25519KeyPair;

/// The private authority an engine holds: the whole account, or one endorsed device of it.
/// ⓘ Not plain `Authority` — [`wisy_protocol::policy::Authority`] is a channel's authority model and
/// `space_authority::Authority` is a Space's settled succession. Three different questions, and one
/// name across them would make every `use super::*` a coin toss.
/// ⓘ Both variants are boxed. An [`Identity`] carries two key pairs and a [`DeviceAuthority`] three,
/// so either inline would make every [`Engine`] the size of the larger — and one allocation per
/// session is not a cost anybody can measure.
pub(super) enum SessionAuthority {
    /// Built from the `identitySeed`. Everything the account can do.
    Account(Box<Identity>),
    /// Built from an endorsed device's own key pair. Delegated surfaces only.
    Device(Box<DeviceAuthority>),
}

/// One endorsed device, and what it knows about the account that endorsed it.
pub(super) struct DeviceAuthority {
    /// This device's own private halves. Never leaves, never travels, never derived from any backup.
    pub(super) pair: DeviceKeyPair,
    /// The id of the published package that names this device's public halves.
    ///
    /// ⚠ The one this device *staged and had published*, never one read off a keyring — a device that
    /// let a document name its own recipient would open whichever wrap it was handed
    /// ([`wisy_protocol::keyring::open_for_device`]).
    pub(super) key_id: String,
    /// The account's self-seal ECDH public point, off the verified identity record.
    pub(super) identity_ecdh_public: [u8; 65],
    /// The account's Ed25519 signing public key, off the same record.
    ///
    /// ⚡ Held so that this engine can say *whose* delegate it is — [`delegation::may_act`] takes the
    /// identity key and the delegate set together, and a device that could not name the first would be
    /// asking readers to take its word for the second.
    pub(super) identity_signing_public: [u8; 32],
}

/// The key one artefact is signed with, without saying which kind of key pair it lives in.
///
/// ⚡ [`DeviceKeyPair`] deliberately does not hand out its [`Ed25519KeyPair`] — a device signing key
/// that can be written down is a device key that cannot die — so this exposes the *operation* and not
/// the pair, the same way that type does.
#[derive(Clone, Copy)]
pub(super) enum Signer<'a> {
    /// The account's own identity key, or a gate seed acting as one.
    Identity(&'a Ed25519KeyPair),
    /// An endorsed device's key.
    Device(&'a DeviceKeyPair),
}

impl Signer<'_> {
    /// Sign one already-built transcript.
    pub(super) fn sign(&self, transcript: &[u8]) -> [u8; 64] {
        match self {
            Signer::Identity(key) => key.sign(transcript),
            Signer::Device(pair) => pair.sign(transcript),
        }
    }

    /// The verify key a reader checks this signature against.
    pub(super) fn public(&self) -> [u8; 32] {
        match self {
            Signer::Identity(key) => key.public_bytes(),
            Signer::Device(pair) => pair.signing_public(),
        }
    }
}

impl SessionAuthority {
    /// The account's own identity, or a refusal naming exactly what is missing.
    ///
    /// ⛔⛔ **The only door, and it is why every identity-only surface is closed on a device without
    /// anybody having listed them.** A call that wants to rewrite the device list, mint a package,
    /// found a Space or export the DNA has to come through here, and on a device there is nothing
    /// behind it.
    fn account(&self) -> Result<&Identity> {
        match self {
            SessionAuthority::Account(identity) => Ok(identity),
            SessionAuthority::Device(_) => Err(EngineError::Invalid(
                "this session is a device of the account, not the account itself — the identity key \
                 is not here, and this is one of the acts only the account may sign",
            )),
        }
    }
}

impl Engine {
    /// The account's own keys, if this engine is the account.
    ///
    /// ⓘ Named for what it *asserts* rather than what it returns: reading `self.as_account()?` at a
    /// call site says *this act is the account's*, which is the fact a reviewer needs.
    pub(super) fn as_account(&self) -> Result<&Identity> {
        self.authority.account()
    }

    /// Whether this engine holds the account's identity key.
    ///
    /// ⚡ For a host drawing a screen — a device should not offer a button whose only outcome is the
    /// refusal above. ⚠ It is **not** the enforcement: the enforcement is that the key is absent.
    pub fn is_account(&self) -> bool {
        matches!(self.authority, SessionAuthority::Account(_))
    }

    /// The key id this engine acts under, on a device — `None` when it is the account itself.
    pub fn acting_key_id(&self) -> Option<String> {
        match &self.authority {
            SessionAuthority::Account(_) => None,
            SessionAuthority::Device(device) => Some(device.key_id.clone()),
        }
    }

    /// The key this engine signs **delegated** artefacts with: an epoch bundle, an admission
    /// capability, a redemption, a fork statement.
    ///
    /// ⚡ Infallible, because every engine has one. What differs is which key a reader will find it
    /// under — and readers accept a set since [`wisy_protocol::delegation`], so both are ordinary.
    pub(super) fn acting(&self) -> Signer<'_> {
        match &self.authority {
            SessionAuthority::Account(identity) => Signer::Identity(identity.signing()),
            SessionAuthority::Device(device) => Signer::Device(&device.pair),
        }
    }

    /// The verify key a reader will check this engine's delegated signatures against.
    pub(super) fn acting_public(&self) -> [u8; 32] {
        self.acting().public()
    }

    /// The signing-authority rule to stamp on what this engine signs, or `None` when there is
    /// nothing to declare.
    ///
    /// ⚡⚡ **A function of which kind of session this is, and of nothing a caller can pass.** That is
    /// what makes the declaration honest: an account signs with the one key every reader since the
    /// first release has accepted and declares nothing, so its records stay byte-identical and every
    /// deployed client keeps reading them. A device declares the rule it genuinely needs, and a
    /// reader that does not implement it says so instead of calling the record forged.
    ///
    /// ⛔ There is deliberately no way to declare it *without* being a device: a stamp a caller could
    /// choose would be a claim about the rule rather than a consequence of it.
    pub(super) fn declared_authority(&self) -> Option<u16> {
        match &self.authority {
            SessionAuthority::Account(_) => None,
            SessionAuthority::Device(_) => Some(delegation::AUTHORITY_VERSION),
        }
    }

    /// The **account's** Ed25519 signing public key, whichever kind of engine this is.
    ///
    /// ⚠⚠ Not [`Engine::acting_public`], and confusing the two is the one mistake this pair makes
    /// possible: put this on a bundle and a device signs a record naming a key it does not hold; put
    /// the other on an identity comparison and a device fails to recognise its own account.
    pub(super) fn identity_signing_public(&self) -> [u8; 32] {
        match &self.authority {
            SessionAuthority::Account(identity) => identity.signing_public(),
            SessionAuthority::Device(device) => device.identity_signing_public,
        }
    }

    /// The account's self-seal ECDH public point.
    pub(super) fn identity_ecdh_public(&self) -> [u8; 65] {
        match &self.authority {
            SessionAuthority::Account(identity) => identity.ecdh_public_raw(),
            SessionAuthority::Device(device) => device.identity_ecdh_public,
        }
    }

    /// The account's own signing key pair.
    ///
    /// ⓘ Test-only, and it exists because an exhibit has to be signed by the key the engine will
    /// check it against — a test that re-derived the identity from the seed would be a second copy of
    /// the derivation, agreeing with itself.
    #[cfg(test)]
    pub(super) fn identity_signing_key(&self) -> &Ed25519KeyPair {
        self.as_account()
            .expect("a test signing as the account holds the account")
            .signing()
    }

    /// The key a checkpoint of this session is sealed under.
    ///
    /// ⓘ Test-only, and it is the derivation rather than the secret: a test that reads a checkpoint's
    /// plaintext is asserting about what went **into** the seal, which is the only way to check that
    /// a field the engine promises not to write is genuinely absent.
    #[cfg(test)]
    pub(super) fn checkpoint_key(&self) -> zeroize::Zeroizing<[u8; 32]> {
        self.account_key().checkpoint_key()
    }

    /// The account's three fingerprints — a function of its public keys and its DID, so a device
    /// answers it as well as the account does.
    pub(super) fn identity_fingerprints(&self) -> Fingerprints {
        fingerprints_from_public(
            &self.did,
            &self.identity_ecdh_public(),
            &self.identity_signing_public(),
        )
    }
}
