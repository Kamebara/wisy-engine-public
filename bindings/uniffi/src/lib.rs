//! UniFFI binding for the Wisy engine — native mobile bindings (iOS + Android) for `wisy-mobile`.
//!
//! A thin wrapper over [`wisy_engine`]: it adds no cryptography, only marshalling. The [`Engine`]
//! object holds a [`wisy_engine::Engine`] behind a non-poisoning mutex — its private identity key and
//! every held epoch key stay in native memory and never cross the FFI boundary. When the foreign
//! object is released the native engine is dropped, zeroizing the held keys.
//!
//! UniFFI has no serde bridge, so compound values cross as JSON strings built from the engine's own
//! serde DTOs (the exact types that feed the WASM and Node bindings) — the binding needs no duplicate
//! structs, and every binding marshals identical shapes. Byte fields cross as native `bytes`
//! (`Vec<u8>`) and `pos` as a native `u64`. The foreign layer JSON-parses the compound values, just
//! as the web and Node consumers parse the WASM/napi returns.
//!
//! Every fallible call surfaces a [`WisyError`] carrying a fixed, secret-free message. Malformed JSON
//! is reported generically (never echoing the offending input), so no value an attacker supplied is
//! reflected back.

#![forbid(unsafe_code)]

use parking_lot::Mutex;
use serde::{de::DeserializeOwned, Serialize};
use std::sync::Arc;

use wisy_engine as engine;

uniffi::setup_scaffolding!("wisy");

/// Errors returned across the FFI boundary. The message is the engine's fixed, secret-free string (or
/// a generic marshalling message); it never carries key material or reflected input.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum WisyError {
    /// An engine or marshalling failure. `message` is safe to surface to the user.
    #[error("{message}")]
    Engine {
        /// Human-readable, secret-free description.
        message: String,
    },
    /// The platform could not supply randomness, so nothing was generated, sealed or minted.
    ///
    /// ⚡ **Its own case, because it is the one failure here a caller acts on differently.** Every
    /// other error on this boundary means *what you handed in was wrong*; this one means *the device
    /// cannot do it right now*, which is the only one worth retrying and the only one worth telling
    /// a person about in those words. ⓘ Coarse on purpose — which draw failed is nobody's business.
    #[error("operating-system randomness is unavailable")]
    RandomnessUnavailable,
    /// This device will not allocate what the call needs, so it did nothing.
    ///
    /// ⚡⚡ **Its own case for the same reason, and the distinction is the one a phone acts on.** An
    /// `Engine` error means *this input was wrong* and a caller is right to drop the message; this
    /// means the message may be perfectly good and the device is full. ⇒ the answers are opposite —
    /// free something, or come back — and a caller matching on a substring to tell them apart is a
    /// caller one wording change away from dropping good messages.
    #[error("{message}")]
    ResourceLimit {
        /// Which ceiling was met. Fixed and secret-free.
        message: String,
    },
    /// This was sealed under an **account key version** this session does not hold.
    ///
    /// ⚡⚡ **Its own case, because it is the one refusal here that is neither a fault nor a wait.**
    /// An `Engine` error means the input was wrong and a caller drops it; this means the input was
    /// fine and the *key* is elsewhere — the answer is to adopt the earlier key or restore from the
    /// DNA code, and no amount of retrying reaches it. ⓘ It carries the version so a screen can name
    /// it; a key version is a small integer this account published, not a secret.
    #[error(
        "this was sealed under account key version {version}, which this session does not hold"
    )]
    AccountKeyVersionUnavailable {
        /// The version the sealed field names.
        version: u32,
    },
}

impl From<engine::EngineError> for WisyError {
    fn from(e: engine::EngineError) -> Self {
        match e {
            engine::EngineError::RandomnessUnavailable => WisyError::RandomnessUnavailable,
            engine::EngineError::ResourceLimit(message) => WisyError::ResourceLimit {
                message: message.to_string(),
            },
            engine::EngineError::AccountKeyVersionUnavailable(version) => {
                WisyError::AccountKeyVersionUnavailable { version }
            }
            other => WisyError::Engine {
                message: other.to_string(),
            },
        }
    }
}

/// Parse a JSON parameter into an engine DTO. A malformed value yields a generic message — the
/// offending input is never reflected back (it could carry attacker-chosen bytes).
fn parse<T: DeserializeOwned>(json: &str) -> Result<T, WisyError> {
    serde_json::from_str(json).map_err(|_| WisyError::Engine {
        message: "invalid parameters".to_string(),
    })
}

/// A channel's identity, which crosses as its two strings rather than as JSON.
///
/// ⓘ The exception to this binding's *compound values cross as JSON* rule, and it earns itself: JSON
/// is here to carry a NESTED shape across a boundary with no serde bridge, and a pair of strings is not
/// one. Two native parameters name a channel on nearly every call, cost nothing, and cannot fail to
/// parse — where a JSON object would add a failure mode to `holds_epoch`, which has none.
fn channel_of(founded_by: String, channel_id: String) -> engine::EngineChannelIdentity {
    engine::EngineChannelIdentity {
        founded_by,
        channel_id,
    }
}

/// Serialize an engine DTO to JSON for the return. The engine's own owned-data types never fail to
/// serialize; a failure is still reported rather than panicked.
fn dump<T: Serialize>(value: &T) -> Result<String, WisyError> {
    serde_json::to_string(value).map_err(|_| WisyError::Engine {
        message: "serialization failed".to_string(),
    })
}

/// A session identity plus the epoch keys it currently holds. The private key material lives in native
/// memory and never crosses the FFI boundary; releasing the foreign object drops it (zeroizing the
/// held keys). Shared as an `Arc` by UniFFI, so mutation goes through an internal mutex.
#[derive(uniffi::Object)]
pub struct Engine {
    inner: Mutex<engine::Engine>,
}

#[uniffi::export]
impl Engine {
    /// Load an identity from the `identitySeed` half of its DNA backup: 32 bytes from which the
    /// Ed25519 signing key and the P-256 self-seal key are both derived. Fails on a wrong length.
    #[uniffi::constructor]
    pub fn from_identity_seed(did: String, identity_seed: Vec<u8>) -> Result<Arc<Self>, WisyError> {
        Ok(Arc::new(Self {
            inner: Mutex::new(engine::Engine::from_identity_seed(did, &identity_seed)?),
        }))
    }

    /// Open a session on an **endorsed device**: this device's own seed, the account's published
    /// identity record, and the published keyring that addresses the account key to it.
    ///
    /// ⛔⛔ **No identity seed goes in and none exists here.** Delegated surfaces only — see
    /// `wisy_protocol::delegation` for the list and, more to the point, the refusals.
    #[uniffi::constructor]
    pub fn from_device_key(
        published_json: String,
        renewals_json: String,
        key_id: String,
        device_seed: Vec<u8>,
        keyring_json: String,
        now_ms: u64,
    ) -> Result<Arc<Self>, WisyError> {
        let published: engine::EngineIdentityRecord = parse(&published_json)?;
        let renewals: Vec<engine::EngineDeviceRenewal> = parse(&renewals_json)?;
        let keyring: engine::EngineKeyring = parse(&keyring_json)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(engine::Engine::from_device_key(
                &published,
                &renewals,
                &key_id,
                &device_seed,
                &keyring,
                now_ms,
            )?),
        }))
    }

    /// Finish the enrollment ceremony **and open the session it produced**, in one call.
    ///
    /// ⚡ The grant is the bootstrap for one window only — between publishing the record and
    /// re-publishing the keyring. From the next session on this is `from_device_key`.
    #[uniffi::constructor]
    pub fn from_device_enrollment(
        staged_seed: Vec<u8>,
        claim_json: String,
        grant_json: String,
        published_json: String,
        now_ms: u64,
    ) -> Result<Arc<Self>, WisyError> {
        let claim: engine::EngineEnrollmentClaim = parse(&claim_json)?;
        let grant: engine::EngineEnrollmentGrant = parse(&grant_json)?;
        let published: engine::EngineIdentityRecord = parse(&published_json)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(engine::Engine::from_device_enrollment(
                &staged_seed,
                &claim,
                &grant,
                &published,
                now_ms,
            )?),
        }))
    }

    // --- identity ----------------------------------------------------------

    /// This identity's DID.
    pub fn did(&self) -> String {
        self.inner.lock().did().to_string()
    }

    /// The raw uncompressed SEC1 self-seal ECDH public point (65 bytes).
    pub fn ecdh_public(&self) -> Vec<u8> {
        self.inner.lock().ecdh_public()
    }

    /// The raw Ed25519 signing public key (32 bytes).
    pub fn signing_public(&self) -> Vec<u8> {
        self.inner.lock().signing_public()
    }

    /// The three identity fingerprints (JSON).
    pub fn fingerprints(&self) -> Result<String, WisyError> {
        dump(&self.inner.lock().fingerprints())
    }

    /// This identity's Shadow Seal — readable code + QR to compare out of band (JSON).
    pub fn shadow_seal(&self) -> Result<String, WisyError> {
        dump(&self.inner.lock().shadow_seal())
    }

    // --- signed identity record --------------------------------------------

    /// Mint a device key: `{ seed, key }` (JSON).
    ///
    /// ⚠⚠ `seed` is the one secret this engine hands out and the host must store it secretly — on
    /// this platform that means the keychain. A device key is deliberately not reachable from the DNA
    /// backup, so nothing else can reproduce it.
    pub fn mint_device_key(&self, device_id: String, created_at: u64) -> Result<String, WisyError> {
        dump(&self.inner.lock().mint_device_key(&device_id, created_at)?)
    }

    /// As an **authorised** device: take a second machine into this account (JSON in, JSON out).
    ///
    /// `account_json` is this account's own `{ did, identitySeed, vaultSeed }`, handed back in from
    /// the keychain; the engine checks the identity half against the identity it already is. ⚡ Both
    /// seeds, because one of them is not an account. `current_json` is the identity record read from
    /// the account's **own server**, and this device must be the identity it publishes.
    ///
    /// Answers `{ key, grant }`. ⚠⚠ **Publish `key` first and hand `grant` over second** — the
    /// proposing device reads the published record before it installs anything.
    pub fn endorse_device_enrollment(
        &self,
        keyring_json: String,
        claim_json: String,
        current_json: String,
        now_ms: u64,
    ) -> Result<String, WisyError> {
        let keyring: engine::EngineKeyring = parse(&keyring_json)?;
        let claim: engine::EngineEnrollmentClaim = parse(&claim_json)?;
        let current: engine::EngineIdentityRecord = parse(&current_json)?;
        dump(
            &self
                .inner
                .lock()
                .endorse_device_enrollment(&keyring, &claim, &current, now_ms)?,
        )
    }

    /// Publish this account's key to exactly `recipients_json`, and to the account's own scalar.
    ///
    /// ⚡ The version moves only when the set loses a device. `current_json` is `"null"` on an account
    /// that has no keyring yet.
    pub fn address_account_key(
        &self,
        current_json: String,
        recipients_json: String,
        renewals_json: String,
        now_ms: u64,
    ) -> Result<String, WisyError> {
        let current: Option<engine::EngineKeyring> = parse(&current_json)?;
        let recipients: Vec<engine::EngineDeviceKey> = parse(&recipients_json)?;
        let renewals: Vec<engine::EngineDeviceRenewal> = parse(&renewals_json)?;
        dump(&self.inner.lock().address_account_key(
            current.as_ref(),
            &recipients,
            &renewals,
            now_ms,
        )?)
    }

    /// Carry **this** device's key forward, without asking the account for anything (JSON in, JSON
    /// out).
    ///
    /// ⚠⚠ Store `seed` under `keyId` before publishing `renewal`.
    pub fn renew_device_key(
        &self,
        published_json: String,
        renewals_json: String,
        created_at: u64,
    ) -> Result<String, WisyError> {
        let published: engine::EngineIdentityRecord = parse(&published_json)?;
        let renewals: Vec<engine::EngineDeviceRenewal> = parse(&renewals_json)?;
        dump(
            &self
                .inner
                .lock()
                .renew_device_key(&published, &renewals, created_at)?,
        )
    }

    /// Every branch of one channel whose root this session holds — what a history transfer is chosen
    /// from (JSON in, JSON out).
    pub fn shareable_history(&self, channel_json: String) -> Result<String, WisyError> {
        let channel: engine::EngineChannelIdentity = parse(&channel_json)?;
        dump(&self.inner.lock().shareable_history(&channel))
    }

    /// Wrap the roots of `branch_ids` to one device this account **currently publishes**.
    ///
    /// ⛔⛔ Enrolling a device does not give it the past; this is the separate act that does. No
    /// identity seed, no vault seed, no account key. ⚠ Branches this session does not hold are
    /// skipped, so `partial history` is reported rather than guessed.
    pub fn share_history(
        &self,
        channel_json: String,
        branch_ids: Vec<String>,
        published_json: String,
        key_id: String,
        now_ms: u64,
    ) -> Result<String, WisyError> {
        let channel: engine::EngineChannelIdentity = parse(&channel_json)?;
        let published: engine::EngineIdentityRecord = parse(&published_json)?;
        dump(&self.inner.lock().share_history(
            &channel,
            &branch_ids,
            &published,
            &key_id,
            now_ms,
        )?)
    }

    /// Take up roots a sibling device shared, each against the record this engine has already
    /// accepted. Answers with the branches whose roots came up.
    pub fn take_history(
        &self,
        channel_json: String,
        shared_json: String,
    ) -> Result<String, WisyError> {
        let channel: engine::EngineChannelIdentity = parse(&channel_json)?;
        let shared: Vec<engine::EngineSharedEpoch> = parse(&shared_json)?;
        dump(&self.inner.lock().take_history(&channel, &shared)?)
    }

    /// Withdraw one device: the record that says so and the keyring that stops addressing it, built
    /// together (JSON in, JSON out). ⚠⚠ Publish the `keyring` first, then the `record`.
    ///
    /// ⛔ Two of three — a successor epoch is still owed in every channel the account is in.
    pub fn revoke_device(
        &self,
        current_json: String,
        keyring_json: String,
        renewals_json: String,
        key_id: String,
        revoked_at: u64,
        created_at: String,
    ) -> Result<String, WisyError> {
        let current: engine::EngineIdentityRecord = parse(&current_json)?;
        let keyring: engine::EngineKeyring = parse(&keyring_json)?;
        let renewals: Vec<engine::EngineDeviceRenewal> = parse(&renewals_json)?;
        dump(&self.inner.lock().revoke_device(
            &current,
            &keyring,
            &renewals,
            &key_id,
            revoked_at,
            &created_at,
        )?)
    }

    /// Take up the account key a published keyring carries, and answer with the version now in force.
    ///
    /// ⛔ `record_key_version` is the `keyVersion` off the account's **signed** identity record; a
    /// keyring below it is refused, which is what stops a host undoing a revoke by serving an old one.
    pub fn adopt_account_key(
        &self,
        keyring_json: String,
        record_key_version: Option<u32>,
    ) -> Result<u32, WisyError> {
        let keyring: engine::EngineKeyring = parse(&keyring_json)?;
        Ok(self
            .inner
            .lock()
            .adopt_account_key(&keyring, record_key_version)?)
    }

    /// Take up a **past** version of the account key, so state sealed before a rotation opens again.
    ///
    /// ⛔ It admits a key and moves nothing: a keyring at or above the current version is refused, so
    /// this can never walk a live session backwards.
    pub fn adopt_past_account_key(&self, keyring_json: String) -> Result<u32, WisyError> {
        let keyring: engine::EngineKeyring = parse(&keyring_json)?;
        Ok(self.inner.lock().adopt_past_account_key(&keyring)?)
    }

    /// Which version of the account key this session seals and opens under.
    pub fn account_key_version(&self) -> u32 {
        self.inner.lock().account_key_version()
    }

    /// Every account key version this session holds, lowest first.
    pub fn account_key_versions(&self) -> Vec<u32> {
        self.inner.lock().account_key_versions()
    }

    /// Whether this session holds the account's identity key rather than one device's.
    pub fn is_account(&self) -> bool {
        self.inner.lock().is_account()
    }

    /// The device key id this session acts under, or `None` on the account itself.
    pub fn acting_key_id(&self) -> Option<String> {
        self.inner.lock().acting_key_id()
    }

    /// The key this session signs epochs, capabilities, redemptions and fork statements with.
    pub fn acting_signing_public(&self) -> Vec<u8> {
        self.inner.lock().acting_signing_public()
    }

    /// Reproduce a device key from the seed the host stored, and hold it under `key_id`, and answer
    /// with the channels where a wrap addressed to it would not open (JSON array).
    ///
    /// ⚠⚠ **Do not drop the answer.** An epoch accepted before the key arrived unwraps here, with no
    /// call of its own to fail, so a minter who wrote this device a ciphertext that decrypts to nothing
    /// looks exactly like one who never addressed it. Each entry is `{ channel, epochId, reason }`; an
    /// empty array is the ordinary case.
    pub fn load_device_key(&self, key_id: String, seed: Vec<u8>) -> Result<String, WisyError> {
        dump(&self.inner.lock().load_device_key(&key_id, &seed)?)
    }

    /// Whether this engine can open a wrap addressed to `key_id`.
    pub fn holds_device_key(&self, key_id: String) -> bool {
        self.inner.lock().holds_device_key(&key_id)
    }

    /// Drop one device key pair — the erasure half of D37's schedule.
    pub fn forget_device_key(&self, key_id: String) {
        self.inner.lock().forget_device_key(&key_id);
    }

    /// Build and sign this identity's public crypto-identity record, fresh and un-rotated (JSON).
    ///
    /// `devices_json` is `{ identitySeq, keys }` — the packages from `mint_device_key`, and a counter
    /// that only ever climbs: an epoch that cites an older copy of this record is refused against it
    /// (D43).
    pub fn sign_identity_record(
        &self,
        created_at: String,
        handle: Option<String>,
        devices_json: String,
    ) -> Result<String, WisyError> {
        let devices: engine::EngineDeviceList = parse(&devices_json)?;
        dump(
            &self
                .inner
                .lock()
                .sign_identity_record(&created_at, handle.as_deref(), devices)?,
        )
    }

    /// Build and sign a rotated identity record continuing from a previous identity. `rotation_json`
    /// is the proof from the previous identity's `attest_successor` (JSON in, JSON out).
    pub fn sign_rotated_identity_record(
        &self,
        created_at: String,
        handle: Option<String>,
        rotated_at: String,
        rotation_json: String,
        devices_json: String,
    ) -> Result<String, WisyError> {
        let rotation: engine::EngineRotationProof = parse(&rotation_json)?;
        let devices: engine::EngineDeviceList = parse(&devices_json)?;
        dump(&self.inner.lock().sign_rotated_identity_record(
            &created_at,
            handle.as_deref(),
            &rotated_at,
            rotation,
            devices,
        )?)
    }

    /// As the PREVIOUS identity, attest to a successor identity fingerprint (rotation continuity, JSON).
    pub fn attest_successor(
        &self,
        new_identity_fp: String,
        rotated_at: String,
    ) -> Result<String, WisyError> {
        dump(
            &self
                .inner
                .lock()
                .attest_successor(&new_identity_fp, &rotated_at)?,
        )
    }

    // --- epoch lifecycle ---------------------------------------------------

    /// Provision a fresh epoch: wrap the root to every live device key of every member, sign the
    /// bundle, and HOLD the root. `params_json` is an `EngineProvisionParams`; returns the signed
    /// `EngineBundle` (JSON). Fails with no members, or a minter who is not one of them.
    pub fn provision_epoch(&self, params_json: String) -> Result<String, WisyError> {
        let params: engine::EngineProvisionParams = parse(&params_json)?;
        let bundle = self.inner.lock().provision_epoch(params)?;
        dump(&bundle)
    }

    /// Accept one epoch of a channel's chain, hold its root if it addresses this device, and advance
    /// the engine's own state for the channel to it.
    ///
    /// `params_json` is an `EngineAcceptParams`; returns the `EngineAcceptedEpoch` (JSON). The whole
    /// decision in one call, against the engine's own state: a genesis only where no chain exists yet,
    /// anything later only on the head this engine last accepted; every resolved identity record
    /// verified and every fact derived from it; the signing key checked against the minter's own
    /// record; device coverage and the sequence ratchet against the floor the engine itself raised;
    /// and only then a root installed. Fails closed on any of them. Re-presenting the accepted head
    /// returns what acceptance returned.
    ///
    /// ⚠⚠ **The one thing this call cannot check, and the host must: that each `resolved` record was
    /// fetched FROM the repository of the DID it names.** A record binds a DID to its keys inside its
    /// own signature — but the signature is made by the key the record itself publishes, so a stranger
    /// can sign a well-formed record naming anybody. What makes it *that* DID's record is where it came
    /// from, and where a thing came from is a fact about the fetch, which an engine with no network can
    /// carry but never establish. ⇒ resolve the DID, read the record from that repository, and refuse a
    /// response whose repository is not the one asked for. An index, a cache or a realtime feed is a
    /// **locator**, never the authority. ⓘ There is no address field left to hand over here — since
    /// D64 nothing is decided from one — so this oath is the whole of what the host still owes.
    pub fn accept_epoch(&self, params_json: String) -> Result<String, WisyError> {
        let params: engine::EngineAcceptParams = parse(&params_json)?;
        let accepted = self.inner.lock().accept_epoch(params)?;
        dump(&accepted)
    }

    /// Where one channel's accepted chain currently ends, as an `EngineChannelHead` (JSON), or `None`
    /// if this engine accepted none of it.
    pub fn channel_head(
        &self,
        founded_by: String,
        channel_id: String,
    ) -> Result<Option<String>, WisyError> {
        let channel = channel_of(founded_by, channel_id);
        self.inner
            .lock()
            .channel_head(&channel)
            .map(|head| dump(&head))
            .transpose()
    }

    /// Sign a withdrawal: disown whatever this identity minted at the slot one record sits in, and
    /// yield to that record. Returns the signed `EngineForkStatement` (JSON) to publish, and reads it
    /// into this engine's own evidence.
    ///
    /// ⚠⚠ **Irrevocable, and there is no revocation call.** It disowns the *slot* and never a named
    /// record of this minter's — a minter who published two rivals would otherwise withdraw one and
    /// keep the other.
    pub fn withdraw_at(
        &self,
        founded_by: String,
        channel_id: String,
        height: u64,
        parent: Option<String>,
    ) -> Result<String, WisyError> {
        let channel = channel_of(founded_by, channel_id);
        let statement = self
            .inner
            .lock()
            .withdraw_at(&channel, height, parent.as_deref())?;
        dump(&statement)
    }

    /// Sign a vote carrying one rival at a contested height, as an `EngineForkStatement` (JSON).
    /// `k = ⌊n/2⌋ + 1` of them move the tip.
    pub fn vote_for(
        &self,
        founded_by: String,
        channel_id: String,
        branch_id: String,
    ) -> Result<String, WisyError> {
        let channel = channel_of(founded_by, channel_id);
        let statement = self.inner.lock().vote_for(&channel, &branch_id)?;
        dump(&statement)
    }

    /// Read somebody's withdrawal into this channel's evidence.
    ///
    /// ⚠ Three answers, not two. A statement about a record this engine has not accepted is *not yet*
    /// — fetch it and hand the same statement in again. A statement whose slot or signer the records
    /// contradict is invalid and nothing is stored.
    pub fn accept_withdrawal(&self, statement_json: String) -> Result<(), WisyError> {
        let statement: engine::EngineForkStatement = parse(&statement_json)?;
        Ok(self.inner.lock().accept_withdrawal(&statement)?)
    }

    /// Read somebody's vote into this channel's evidence.
    pub fn accept_vote(&self, statement_json: String) -> Result<(), WisyError> {
        let statement: engine::EngineForkStatement = parse(&statement_json)?;
        Ok(self.inner.lock().accept_vote(&statement)?)
    }

    /// Seal one channel's acceptance state to this identity for reload after a restart, as an
    /// `EngineSealedField` (JSON). Only the same identity can load it back; an altered byte fails
    /// closed. ⚠ Authenticated, never fresh — a host replaying an older checkpoint rewinds only its
    /// own view.
    pub fn export_channel_checkpoint(
        &self,
        founded_by: String,
        channel_id: String,
    ) -> Result<String, WisyError> {
        let channel = channel_of(founded_by, channel_id);
        let sealed = self.inner.lock().export_channel_checkpoint(&channel)?;
        dump(&sealed)
    }

    /// Load a channel's acceptance state this identity sealed earlier; returns the resumed
    /// `EngineChannelHead` (JSON). Fails if the engine already holds state for the channel — an
    /// import never rolls a live chain back.
    /// Move a checkpoint sealed under an older account key version onto the current one. Returns an
    /// `EngineSealedField` (JSON).
    ///
    /// ⚡ Does not touch the session, so it is safe to run over a whole store: a stored position is
    /// re-sealed as bytes rather than imported, and a live chain is never rolled back to it.
    pub fn reseal_channel_checkpoint(&self, sealed_json: String) -> Result<String, WisyError> {
        let sealed: engine::EngineSealedField = parse(&sealed_json)?;
        dump(&self.inner.lock().reseal_channel_checkpoint(&sealed)?)
    }

    pub fn import_channel_checkpoint(&self, sealed_json: String) -> Result<String, WisyError> {
        let sealed: engine::EngineSealedField = parse(&sealed_json)?;
        let head = self.inner.lock().import_channel_checkpoint(&sealed)?;
        dump(&head)
    }

    /// Whether this engine currently holds the key for one channel's epoch.
    ///
    /// ⚠⚠ An epoch is named by its channel **and** its id: an `epoch_id` is a string its minter
    /// chooses and nothing makes it unique across channels.
    ///
    /// ⚠⚠ **An error where two accepted records carry that `epoch_id`.** A minter chooses the id, so
    /// two rivals at a contested height can share one — and *which of them* is a question this engine
    /// will not answer by guessing. Use `holds_branch` where the answer must exist.
    pub fn holds_epoch(
        &self,
        founded_by: String,
        channel_id: String,
        epoch_id: String,
    ) -> Result<bool, WisyError> {
        let channel = channel_of(founded_by, channel_id);
        Ok(self.inner.lock().holds_epoch(&channel, &epoch_id)?)
    }

    /// Whether the root of one **accepted record** is held, named by its branch id.
    pub fn holds_branch(&self, founded_by: String, channel_id: String, branch_id: String) -> bool {
        let channel = channel_of(founded_by, channel_id);
        self.inner.lock().holds_branch(&channel, &branch_id)
    }

    /// The code that opens one accepted record's gate — the invitation a member passes on (D32.1j).
    ///
    /// ⚡ Holding the root **is** the membership test, so there is no permission check: a non-member
    /// holds no root and gets an error. ⓘ `None` where the door is not a rotating code gate.
    ///
    /// ⛔⛔ **Never log, screenshot or persist what this returns.** It is the channel's next
    /// invitation, and one entry is exactly what it is worth.
    pub fn read_gate_code(
        &self,
        founded_by: String,
        channel_id: String,
        branch_id: String,
    ) -> Result<Option<String>, WisyError> {
        let channel = channel_of(founded_by, channel_id);
        Ok(self.inner.lock().read_gate_code(&channel, &branch_id)?)
    }

    /// Drop a single held epoch key and every secret derived from it (zeroized). No-op if not held.
    ///
    /// ⚠⚠ **An error rather than silence** where the `epoch_id` names two records: being told a key
    /// is gone when it is not is the worst answer this call can give.
    pub fn forget_epoch(
        &self,
        founded_by: String,
        channel_id: String,
        epoch_id: String,
    ) -> Result<(), WisyError> {
        let channel = channel_of(founded_by, channel_id);
        self.inner.lock().forget_epoch(&channel, &epoch_id)?;
        Ok(())
    }

    /// Drop one **accepted record's** root and its chains, named by branch id, leaving every other
    /// branch of the channel as it was.
    pub fn forget_branch(&self, founded_by: String, channel_id: String, branch_id: String) {
        let channel = channel_of(founded_by, channel_id);
        self.inner.lock().forget_branch(&channel, &branch_id);
    }

    /// Drop every held epoch key (each zeroized).
    pub fn forget_all_epochs(&self) {
        self.inner.lock().forget_all_epochs();
    }

    // --- messages (v2 ratchet) --------------------------------------------

    /// Seal a message under a held epoch key. `key_id` is which published device **key id** is sending.
    /// Returns the `EngineSealedMessage` (JSON). Fails if the key is not held, or if the epoch has not
    /// been accepted at a record yet — a message is sealed on that record's address.
    ///
    /// ⚠⚠ **No `pos` argument, and there must not be one.** The send counter is engine state: a
    /// caller-owned counter that restarts writes two messages at one coordinate under one key. The
    /// position used comes back on the message.
    ///
    /// ⚠⚠ **A key id, not the `device_id` a device was minted under** — different values with different
    /// lifetimes, and the rule admitting a sender checks the key id the epoch's snapshot lists.
    ///
    /// ⚠⚠ `channel_id` names the key and is deliberately **not** carried on the returned message: a
    /// channel id beside a ciphertext is the identifier `branch_tag` exists to keep off a record.
    ///
    /// ⚠⚠ **No `epoch_id` argument either, and there must not be one.** The branch a message is
    /// sealed on is a branch id the engine derived from its own canonicalization; a caller
    /// naming an epoch was a caller choosing the key schedule its own message would be judged under,
    /// which is the input the receive side has refused since the `branch_tag` selector landed (D57).
    pub fn seal_message(
        &self,
        founded_by: String,
        channel_id: String,
        key_id: String,
        plaintext: Vec<u8>,
    ) -> Result<String, WisyError> {
        let channel = channel_of(founded_by, channel_id);
        let sealed = self
            .inner
            .lock()
            .seal_message(&channel, &key_id, &plaintext)?;
        dump(&sealed)
    }

    /// Open a sealed message. `msg_json` is an `EngineSealedMessage`. Returns the plaintext bytes.
    /// Fails if no held root of this channel answers the tag it was filed under, if its sender is not
    /// one the branch's signed member set names, if its position is further ahead of the chain than a
    /// chain may jump, or if authentication fails.
    ///
    /// ⚠⚠ **Takes no branch argument, and must not be given one** — the branch feeds a key derivation
    /// and the AAD, so naming it would be choosing the key schedule rather than identifying it (D57).
    ///
    /// ⓘ A message that fails to authenticate changes nothing: the chain, its retained keys and every
    /// consumed position are left as they were.
    pub fn open_message(
        &self,
        founded_by: String,
        channel_id: String,
        msg_json: String,
    ) -> Result<Vec<u8>, WisyError> {
        let channel = channel_of(founded_by, channel_id);
        let msg: engine::EngineSealedMessage = parse(&msg_json)?;
        Ok(self.inner.lock().open_message(&channel, &msg)?)
    }

    // --- quoting across an epoch boundary ---------------------------------

    /// Seal a fragment of `parent_json` (an `EngineSealedMessage`) under the epoch that message was
    /// written in. Returns an `EngineSealedQuote` as JSON.
    ///
    /// ⚠⚠ The reply carrying it is an ordinary `seal_message` on the current tip; this is only the
    /// quotation inside it. No epoch, branch or root is named.
    pub fn seal_quote(
        &self,
        founded_by: String,
        channel_id: String,
        key_id: String,
        parent_json: String,
        fragment: Vec<u8>,
    ) -> Result<String, WisyError> {
        let channel = channel_of(founded_by, channel_id);
        let parent: engine::EngineSealedMessage = parse(&parent_json)?;
        dump(
            &self
                .inner
                .lock()
                .seal_quote(&channel, &key_id, &parent, &fragment)?,
        )
    }

    /// Open a quoted fragment. Fails with `encrypted history: …` when this device holds no key of the
    /// epoch it was written under — a lock rather than a failure.
    pub fn open_quote(
        &self,
        founded_by: String,
        channel_id: String,
        quote_json: String,
    ) -> Result<Vec<u8>, WisyError> {
        let channel = channel_of(founded_by, channel_id);
        let quote: engine::EngineSealedQuote = parse(&quote_json)?;
        Ok(self.inner.lock().open_quote(&channel, &quote)?)
    }

    // --- metadata-privacy references --------------------------------------

    /// The per-epoch members-only channel pseudonym for a held epoch. Fails if the key is not held.
    pub fn channel_tag(
        &self,
        founded_by: String,
        channel_id: String,
        epoch_id: String,
    ) -> Result<String, WisyError> {
        let channel = channel_of(founded_by, channel_id);
        Ok(self.inner.lock().channel_tag(&channel, &epoch_id)?)
    }

    /// Found a Space: draw its entropy, sign its genesis, and return the record to publish (JSON).
    ///
    /// ⚡ The nonce is the engine's, not the caller's — it is what separates two Spaces one account
    /// founds in the same second, and a host that could supply it could supply a constant.
    pub fn found_space(&self, created_at: String) -> Result<String, WisyError> {
        dump(&self.inner.lock().found_space(&created_at)?)
    }

    /// Sign a Space's display record under this identity's key.
    ///
    /// ⚠ Does not check that this identity is authorised — nothing here can. `verify_space_profile`
    /// is what decides, and every reader applies it, including this author's own next session.
    pub fn sign_space_profile(&self, draft_json: String) -> Result<String, WisyError> {
        let draft: engine::EngineSpaceProfileDraft = parse(&draft_json)?;
        dump(&self.inner.lock().sign_space_profile(&draft)?)
    }

    /// Sign a Space's authority record — which keys may speak for it — under this identity's key.
    pub fn sign_space_policy(&self, draft_json: String) -> Result<String, WisyError> {
        let draft: engine::EngineSpacePolicyDraft = parse(&draft_json)?;
        dump(&self.inner.lock().sign_space_policy(&draft)?)
    }

    /// Sign a step of a Space's **founding** authority onto a successor key.
    ///
    /// ⛔⛔ **A move, not an addition.** Once the result is published, the key that signed it is
    /// retired and only the successor may sign what comes next — including the next transition. There
    /// is no undo, and a surface offering this owes somebody that sentence before the press.
    ///
    /// ⚠ **What comes back is half a record.** `nextSignature` is zero-filled until the receiving
    /// device has run [`Self::accept_space_founder_transition`] over these exact fields.
    pub fn sign_space_founder_transition(&self, draft_json: String) -> Result<String, WisyError> {
        let draft: engine::EngineSpaceFounderTransitionDraft = parse(&draft_json)?;
        dump(&self.inner.lock().sign_space_founder_transition(&draft)?)
    }

    /// Accept a founder transition under the key it hands the Space's authority to.
    ///
    /// ⛔⛔ **The half that makes it a decision rather than a proposal.** The retiring key signs a
    /// *position* — the pinned policy link, the pinned revision, the seq floor — and a key the
    /// account has retired can sign any number of positions and grind their ids. This says *this
    /// exact one*, over the whole of what the predecessor signed.
    pub fn accept_space_founder_transition(
        &self,
        transition_json: String,
    ) -> Result<String, WisyError> {
        let transition: engine::EngineSpaceFounderTransition = parse(&transition_json)?;
        dump(
            &self
                .inner
                .lock()
                .accept_space_founder_transition(&transition)?,
        )
    }

    /// Seal what this reader has **proved** about a Space's founding authority.
    ///
    /// ⛔⛔ **Only ever written from a reading that stands `current`** — a floor written under a lag
    /// would pin a key the account had already retired, by the reader's own hand.
    ///
    /// ⚡ A shortcut, never an authority: the signed history stays the fallback, and this only stops
    /// the fallback being a *downgrade* when a repository withholds a transition it once served.
    pub fn seal_space_authority(
        &self,
        genesis_json: String,
        profiles_json: String,
        policies_json: String,
        succession_json: String,
        identity_json: String,
    ) -> Result<String, WisyError> {
        let genesis: engine::EngineSpaceGenesis = parse(&genesis_json)?;
        let profiles: Vec<engine::EngineSpaceProfile> = parse(&profiles_json)?;
        let policies: Vec<engine::EngineSpacePolicy> = parse(&policies_json)?;
        let succession: Vec<engine::EngineSpaceFounderTransition> = parse(&succession_json)?;
        let identity: Vec<engine::EngineIdentityRecord> = parse(&identity_json)?;
        dump(&self.inner.lock().seal_space_authority(
            &genesis,
            &profiles,
            &policies,
            &succession,
            &identity,
        )?)
    }

    /// Move a floor this identity sealed under an older account key version onto the current one.
    /// Returns an `EngineSealedField` (JSON).
    ///
    /// ⛔ It re-seals what it opened, never what it was handed.
    pub fn reseal_space_authority(&self, field_json: String) -> Result<String, WisyError> {
        let field: engine::EngineSealedField = parse(&field_json)?;
        dump(&self.inner.lock().reseal_space_authority(&field)?)
    }

    /// Open a floor this identity sealed earlier. ⚠ Fails closed on another identity's and on any
    /// altered byte — a floor a host could write would be a host choosing which revisions a retired
    /// key gets to have signed.
    pub fn open_space_authority(&self, field_json: String) -> Result<String, WisyError> {
        let field: engine::EngineSealedField = parse(&field_json)?;
        dump(&self.inner.lock().open_space_authority(&field)?)
    }

    /// Take up a floor the **previous** identity proved, on the handover that proves it was this
    /// one's.
    ///
    /// ⛔⛔ The one moment a floor is not re-derived, so what carries it is the identity pair the
    /// transfer itself stands on. The two records must prove the succession **and** name this engine
    /// as the successor, or this refuses — otherwise it is a signing oracle for floors.
    pub fn adopt_space_authority(
        &self,
        floor_json: String,
        previous_json: String,
        next_json: String,
    ) -> Result<String, WisyError> {
        let floor: engine::EngineSpaceAuthorityFloor = parse(&floor_json)?;
        let previous: engine::EngineIdentityRecord = parse(&previous_json)?;
        let next: engine::EngineIdentityRecord = parse(&next_json)?;
        dump(
            &self
                .inner
                .lock()
                .adopt_space_authority(&floor, &previous, &next)?,
        )
    }

    /// Every branch of this channel the engine can read, as a JSON array of `{ branchId, epochId,
    /// epochNumber, channelTag, branchTag }` — what to ask an index for, and what its answers will
    /// be filed under.
    ///
    /// ⚠ Read-only in both directions: no call takes a tag or a branch id back.
    pub fn readable_branch_routes(
        &self,
        founded_by: String,
        channel_id: String,
    ) -> Result<String, WisyError> {
        let channel = channel_of(founded_by, channel_id);
        dump(&self.inner.lock().readable_branch_routes(&channel))
    }

    /// Encrypt a channel reference under a held epoch key → opaque blob for a public record.
    /// `reference_json` is an `EngineEpochRef`; returns an `EngineEncryptedRef` (JSON).
    pub fn encrypt_epoch_ref(
        &self,
        founded_by: String,
        channel_id: String,
        epoch_id: String,
        reference_json: String,
    ) -> Result<String, WisyError> {
        let channel = channel_of(founded_by, channel_id);
        let reference: engine::EngineEpochRef = parse(&reference_json)?;
        let out = self
            .inner
            .lock()
            .encrypt_epoch_ref(&channel, &epoch_id, &reference)?;
        dump(&out)
    }

    /// Recover a channel reference from a held epoch key. `env_json` is an `EngineEncryptedRef`;
    /// returns an `EngineEpochRef` (JSON). Fails if not held or the blob is malformed.
    pub fn decrypt_epoch_ref(
        &self,
        founded_by: String,
        channel_id: String,
        epoch_id: String,
        env_json: String,
    ) -> Result<String, WisyError> {
        let channel = channel_of(founded_by, channel_id);
        let env_ref: engine::EngineEncryptedRef = parse(&env_json)?;
        let out = self
            .inner
            .lock()
            .decrypt_epoch_ref(&channel, &epoch_id, &env_ref)?;
        dump(&out)
    }

    /// Seal a short value — a channel address — so only this identity can read it back. Returns an
    /// `EngineSealedField` (JSON). Keyed on the identity scalar, so it survives a DNA restore onto
    /// another device.
    ///
    /// ⚠ Fresh bytes on every call over identical input: compare this field's presence, not its value.
    pub fn seal_self_index(&self, plaintext: String) -> Result<String, WisyError> {
        dump(&self.inner.lock().seal_self_index(&plaintext)?)
    }

    /// Recover a value sealed to this identity. `field_json` is an `EngineSealedField`. Fails under
    /// another identity's key, which is an ordinary answer when sweeping a repository — not every
    /// record on it was sealed by this scalar.
    pub fn open_self_index(&self, field_json: String) -> Result<String, WisyError> {
        let field: engine::EngineSealedField = parse(&field_json)?;
        Ok(self.inner.lock().open_self_index(&field)?)
    }

    // ⛔⛔ **The admission gates stood here: `build_epoch_code_gate`, `redeem_epoch_code_gate`,
    // `wrap_epoch_for_gate`, `redeem_question_gate` and `create_question_gate`.** Every one of them
    // moved an **epoch key** to somebody who typed a secret, which is the arrangement D32.1a reversed:
    // a gate authorises entry and delivers no key. What passing a gate buys now is one signed
    // capability to mint the *next* epoch — membership from the next height, and not one message of
    // what came before.
    //
    // ⚠ A v4 gate reaching this build is refused for its **shape**, in `accept_epoch`, before any
    // signature is looked at.

    /// Issue an admission capability as an inviting member, signed with this identity's own key.
    /// Returns an `EngineSignedCapability` (JSON).
    ///
    /// ⚡ The issuer is **not** a parameter — it is this engine's DID and current signing fingerprint.
    /// `previous_json` is the record the issuer is reading; `channel_json` states the founder half,
    /// which no bundle names.
    pub fn issue_invite_capability(
        &self,
        channel_json: String,
        previous_json: String,
        joiner_did: String,
        not_before: u64,
        not_after: u64,
    ) -> Result<String, WisyError> {
        let channel: engine::EngineChannelIdentity = parse(&channel_json)?;
        let previous: engine::EngineBundle = parse(&previous_json)?;
        dump(&self.inner.lock().issue_invite_capability(
            &channel,
            &previous,
            &joiner_did,
            not_before,
            not_after,
        )?)
    }

    /// Spend a capability at exactly one transition, signed with this identity's own key. Returns an
    /// `EngineAdmission` (JSON).
    ///
    /// ⚡⚡ The joiner signs their own arrival: a capability naming somebody else is refused here.
    /// `members_json` is the same list that goes to `provision_epoch`, and the member-set hash the
    /// redemption names is computed from it.
    pub fn redeem_capability(
        &self,
        capability_json: String,
        previous_json: String,
        members_json: String,
    ) -> Result<String, WisyError> {
        let capability: engine::EngineSignedCapability = parse(&capability_json)?;
        let previous: engine::EngineBundle = parse(&previous_json)?;
        let members: Vec<engine::EngineMember> = parse(&members_json)?;
        dump(
            &self
                .inner
                .lock()
                .redeem_capability(&capability, &previous, &members)?,
        )
    }
}

// --- free functions --------------------------------------------------------

/// The rules a new channel is created with, as an `EnginePolicy` (JSON) — so a caller says what it
/// wants to differ, not all seven fields.
#[uniffi::export]
pub fn default_policy() -> Result<String, WisyError> {
    dump(&engine::default_policy())
}

/// Create a channel gate: an `EngineCreatedGate` (JSON) of `{ gate, sealedSeed }`. `kind` is
/// `epoch-code` or `question`.
///
/// ⛔ The seed signs admissions and opens nothing — no epoch key is reachable from it, ever.
#[uniffi::export]
pub fn create_gate(kind: String, secret: String) -> Result<String, WisyError> {
    dump(&engine::create_gate(&kind, &secret)?)
}

/// Issue a capability under a channel's gate: open the sealed seed with the secret, sign one `admit`
/// for one joiner, and drop the seed. Returns an `EngineSignedCapability` (JSON).
///
/// ⚡ No engine and no membership — a gate is a key, so whoever holds the secret can issue. ⛔ The seed
/// itself never crosses this boundary.
#[uniffi::export]
pub fn issue_gate_capability(
    channel_json: String,
    previous_json: String,
    sealed_seed_json: String,
    secret: String,
    joiner_did: String,
    not_before: u64,
    not_after: u64,
) -> Result<String, WisyError> {
    let channel: engine::EngineChannelIdentity = parse(&channel_json)?;
    let previous: engine::EngineBundle = parse(&previous_json)?;
    // ⓘ Optional since D32.1j: a code gate publishes its own envelope on the epoch record, so this
    // argument is what a **question** gate still needs and nothing else supplies it. ⓘ `"null"` is the
    // JSON a caller with no envelope sends, which is what keeps the signature one string per argument.
    let sealed: Option<engine::EngineSealedGateSeed> = parse(&sealed_seed_json)?;
    dump(&engine::issue_gate_capability(
        &channel,
        &previous,
        sealed.as_ref(),
        &secret,
        &joiner_did,
        not_before,
        not_after,
    )?)
}

/// Why this capability could not be carried into an epoch minted on `previous` at `at`, or `None`
/// when nothing about the capability itself stands in the way.
///
/// ⚡⚡ For choosing which of the invitations in hand is worth spending — a joiner can hold several,
/// and picking the first found lets a dud shadow one that works.
///
/// ⛔⛔ **Not an acceptance verdict.** It sees no redemption, no predecessor branch id, no height and
/// no resulting membership, because none of them exists yet when the question is asked.
/// `accept_epoch` is the whole verdict, and every reader applies it afterwards.
///
/// ⚠ `issuer_json` is the issuing member's `EngineIdentityRecord` — absent, or one that does not
/// verify, is a **refusal** for an invite capability. Ignored for a gate, whose issuer is a key the
/// signed policy already publishes.
#[uniffi::export]
pub fn capability_refusal(
    channel_json: String,
    previous_json: String,
    capability_json: String,
    issuer_json: Option<String>,
    at: u64,
) -> Result<Option<String>, WisyError> {
    let channel: engine::EngineChannelIdentity = parse(&channel_json)?;
    let previous: engine::EngineBundle = parse(&previous_json)?;
    let capability: engine::EngineSignedCapability = parse(&capability_json)?;
    let issuer: Option<engine::EngineIdentityRecord> =
        issuer_json.as_deref().map(parse).transpose()?;
    Ok(engine::capability_refusal(
        &channel,
        &previous,
        &capability,
        issuer.as_ref(),
        at,
    )?)
}

/// Verify a public crypto-identity record end to end (fingerprint consistency, own signature, and the
/// rotation proof if present). `record_json` is an `EngineIdentityRecord`; returns the verified
/// `EngineFingerprints` (JSON). Fails if verification fails.
#[uniffi::export]
pub fn verify_identity_record(record_json: String) -> Result<String, WisyError> {
    let record: engine::EngineIdentityRecord = parse(&record_json)?;
    let fingerprints = engine::verify_identity_record(&record)?;
    dump(&fingerprints)
}

/// Every device key a verified identity record and its published successions resolve to — plus, in
/// their own fields, the devices whose succession is **unresolved** and the ones that were refused.
///
/// ⚡⚡ **What a device list must be built from, and the reason is that `keys` alone cannot say
/// *contested*.** A device with two genuine successors carries no key at all, so a list built from
/// keys shows it as absent — which reads as expired or offline, invites the one useless response,
/// and names the wrong party. ⇒ `contested` is a field, and the row it produces is its own state.
#[uniffi::export]
pub fn resolve_device_keys(
    record_json: String,
    renewals_json: String,
) -> Result<String, WisyError> {
    let record: engine::EngineIdentityRecord = parse(&record_json)?;
    let renewals: Vec<engine::EngineDeviceRenewal> = parse(&renewals_json)?;
    dump(&engine::resolve_device_keys(&record, &renewals)?)
}

/// The record id of a verified identity record — what a minter cites about a member, and what every
/// reader derives for itself when it checks that citation (D64).
///
/// ⚠⚠ **It is a name for what the author signed, and never the address the record was fetched at.**
/// An address is chosen by whoever serves the bytes, so comparing one made two honest readers of the
/// same record disagree — and, on the epoch side, made one signed record at two addresses read as two.
#[uniffi::export]
pub fn identity_record_id(record_json: String) -> Result<String, WisyError> {
    let record: engine::EngineIdentityRecord = parse(&record_json)?;
    Ok(engine::verified_record_id(&record)?)
}

/// The branch id of one epoch bundle — the name every call that speaks *about* a record takes: which
/// rival to vote for, whether a root is held, which branch to forget (D64).
///
/// ⚡ Computed here from a bundle the caller already holds, so two callers with one signed record get
/// one answer. ⓘ A chain's *predecessor* needs no call: it is `channelHead().branchId`.
#[uniffi::export]
pub fn branch_id(bundle_json: String) -> Result<String, WisyError> {
    let bundle: engine::EngineBundle = parse(&bundle_json)?;
    Ok(engine::branch_id(&bundle)?)
}

/// Verify that `next_json` is the identity `previous_json` handed over to. Both are
/// `EngineIdentityRecord`; returns `next`'s `EngineFingerprints` (JSON). Fails if either record is
/// invalid, they are not one account, or the previous identity's own key did not attest to exactly
/// this succession.
///
/// ⚠⚠ **Use this, never four checks of your own.** A single record cannot prove a succession: anyone
/// can sign a valid rotation proof with their own key and write somebody else's fingerprint beside it.
/// Only the previous record carries the keys that fingerprint is computed from.
#[uniffi::export]
pub fn verify_identity_successor(
    previous_json: String,
    next_json: String,
) -> Result<String, WisyError> {
    let previous: engine::EngineIdentityRecord = parse(&previous_json)?;
    let next: engine::EngineIdentityRecord = parse(&next_json)?;
    dump(&engine::verify_identity_successor(&previous, &next)?)
}

/// Verify a signed epoch bundle: its member set and wrap list hash to the values the header claims,
/// and the provisioner's signature covers that header. `bundle_json` is an `EngineBundle`; fails if
/// any of it fails.
///
/// ⚠ Cryptography, not authorization — it proves the bundle is intact and that whoever holds
/// `signingPublicKey` produced it. Whether that key belongs to `createdBy`, and whether `createdBy`
/// was entitled to mint this epoch, is the caller's decision against the previous epoch's member set.
#[uniffi::export]
pub fn verify_epoch_bundle(bundle_json: String) -> Result<(), WisyError> {
    let bundle: engine::EngineBundle = parse(&bundle_json)?;
    engine::verify_epoch_bundle(&bundle)?;
    Ok(())
}

/// What the chain rule alone says about `next` following `previous` — structure, and **not a security
/// verdict**. Both arguments are `EngineBundle` JSON; returns an `EngineTransitionDelta`
/// (`{ added, removed }`, both DID-sorted).
///
/// ⛔ **It was called `verify_epoch_transition`, and the name promised more than it does.** It
/// **authenticates no admission exhibit**: under `gated` a forged capability whose every structural
/// field is right passes here. ⚠ Not for want of the gate key — the predecessor's signed policy carries
/// it. What this form has no route to is the **joiner's** identity, and the redemption is signed by the
/// joiner, so the pair can never both be checked; a half-checked exhibit reads like a checked one, so it
/// claims none of it. `Engine::accept_epoch` is the only complete acceptance verdict, and a caller
/// deciding whether to trust an epoch wants that one.
///
/// What this does establish: both bundles verify against their own signatures and digests, the height
/// follows, the minter is somebody the predecessor's signed member set names, no role was restated,
/// and the door's structural obligations are met. It verifies both bundles itself, so a caller cannot
/// forget to.
///
/// ⚠ `removed` is reported, never validated — this layer cannot tell a departure from an outage.
#[uniffi::export]
pub fn inspect_epoch_transition(
    previous_json: String,
    next_json: String,
    creator_did: String,
) -> Result<String, WisyError> {
    let previous: engine::EngineBundle = parse(&previous_json)?;
    let next: engine::EngineBundle = parse(&next_json)?;
    dump(&engine::inspect_epoch_transition(
        &previous,
        &next,
        &creator_did,
    )?)
}

/// Whether a channel's first epoch is one a chain may start from: minted by the channel's creator,
/// and naming them. `first_json` is an `EngineBundle`; fails otherwise.
#[uniffi::export]
pub fn verify_epoch_genesis(first_json: String, creator_did: String) -> Result<(), WisyError> {
    let first: engine::EngineBundle = parse(&first_json)?;
    engine::verify_epoch_genesis(&first, &creator_did)?;
    Ok(())
}

/// Seal one display field of a channel record (name, description, tags, note) under the
/// channelId-derived key. Returns an `EngineSealedField` (JSON) to store on the record.
///
/// ⚠ Metadata privacy, not message secrecy: anyone holding the record can open it.
#[uniffi::export]
pub fn seal_channel_field(channel_id: String, plaintext: String) -> Result<String, WisyError> {
    dump(&engine::seal_channel_field(&channel_id, &plaintext)?)
}

/// Recover one sealed display field. `field_json` is an `EngineSealedField`. Fails on a wrong
/// channelId or tampered bytes — to a caller both mean "a channel this record cannot name".
#[uniffi::export]
pub fn open_channel_field(channel_id: String, field_json: String) -> Result<String, WisyError> {
    let field: engine::EngineSealedField = parse(&field_json)?;
    Ok(engine::open_channel_field(&channel_id, &field)?)
}

/// The per-channel opaque reference (participant-derivable, key-free). Takes the channel's founder as
/// well as its rkey — an rkey is unique in one repository and this is a global address (D10).
#[uniffi::export]
pub fn derive_channel_ref(founded_by: String, channel_id: String) -> String {
    engine::derive_channel_ref(&channel_of(founded_by, channel_id))
}

/// The opaque per-(channel, invitee) reference (key-free).
#[uniffi::export]
pub fn derive_invitee_ref(founded_by: String, channel_id: String, invitee_did: String) -> String {
    engine::derive_invitee_ref(&channel_of(founded_by, channel_id), &invitee_did)
}

/// Every domain-separating string in the protocol, rendered over fixed inputs, as a JSON array of
/// `{ name, feeds, introducedIn, bytesHex }`.
///
/// ⚡ Takes nothing and cannot fail. It is the surface a fifth implementation is held to, and the only
/// vector here that is per-string rather than per-operation.
#[uniffi::export]
pub fn conformance_catalog() -> Result<String, WisyError> {
    dump(&engine::conformance_catalog())
}

/// The signing-authority rule this build stamps on what a device signs.
///
/// ⓘ For **reporting** which rule a record was written under, never for choosing one.
#[uniffi::export]
pub fn authority_version() -> u16 {
    engine::AUTHORITY_VERSION
}

/// The whole signing-authority compatibility statement, as a JSON array of
/// `{ declared?, signers, olderReader, thisReader }`.
#[uniffi::export]
pub fn authority_compatibility() -> Result<String, WisyError> {
    dump(&engine::authority_compatibility())
}

/// Draw a fresh account under `did`, as JSON: `{ did, identitySeed, vaultSeed }`.
///
/// ⚠⚠ Both seeds are secrets. `identitySeed` goes to `fromIdentitySeed` and is what this device keeps
/// in its keychain; the whole value goes to `encodeDna` once, for a person to write down.
#[uniffi::export]
pub fn create_dna(did: String) -> Result<String, WisyError> {
    dump(&engine::create_dna(&did)?)
}

/// Write the `WISY-KEY-2.` code a person keeps. ⚠⚠ The returned string is the account.
#[uniffi::export]
pub fn encode_dna(dna_json: String) -> Result<String, WisyError> {
    Ok(engine::encode_dna(&parse(&dna_json)?)?)
}

/// Read a DNA code back, as JSON. A `WISY-KEY-1` code fails with `unsupported protocol version: 1` —
/// it is a real backup in the key model protocol 5 replaced, and there is no migration.
#[uniffi::export]
pub fn decode_dna(code: String) -> Result<String, WisyError> {
    dump(&engine::decode_dna(&code)?)
}

/// As the **proposing** device: stage a device key here and make the request to carry (JSON).
///
/// Answers `{ seed, claim }`. ⚠⚠ `seed` is the secret to stage — on this platform, the keychain. ⛔
/// `claim` is shown on a screen and carries no secret; keep the two apart.
///
/// ⓘ Free rather than a method, because the machine calling it has no identity yet.
#[uniffi::export]
pub fn begin_device_enrollment(
    did: String,
    device_id: String,
    now_ms: u64,
) -> Result<String, WisyError> {
    dump(&engine::begin_device_enrollment(&did, &device_id, now_ms)?)
}

/// As the **proposing** device, once the account has published: check everything and answer with what
/// to install (JSON).
///
/// `published_json` must be the identity record this device read from the account's own server — the
/// one input that did not arrive down the hand-carried path.
///
/// Answers `{ deviceId, keyId, account }`, where `account` is a DNA — the same `{ did, identitySeed,
/// vaultSeed }` `decode_dna` hands back. ⚠⚠ **It is the account**, on the same terms as a restore.
#[uniffi::export]
pub fn complete_device_enrollment(
    staged_seed: Vec<u8>,
    claim_json: String,
    grant_json: String,
    published_json: String,
    now_ms: u64,
) -> Result<String, WisyError> {
    let claim: engine::EngineEnrollmentClaim = parse(&claim_json)?;
    let grant: engine::EngineEnrollmentGrant = parse(&grant_json)?;
    let published: engine::EngineIdentityRecord = parse(&published_json)?;
    dump(&engine::complete_device_enrollment(
        &staged_seed,
        &claim,
        &grant,
        &published,
        now_ms,
    )?)
}

/// Verify a Space's genesis record and return the `spaceId` it derives to.
///
/// ⚡⚡ **The whole of what a replica has to satisfy, and it asks nobody anything.** A Space's id is a
/// hash of the bytes its founder signed, so a copy found in a stranger's repository derives the same
/// id as the founder's own — which is what lets a Space outlive the account that made it.
#[uniffi::export]
pub fn verify_space_genesis(genesis_json: String) -> Result<String, WisyError> {
    let genesis: engine::EngineSpaceGenesis = parse(&genesis_json)?;
    Ok(engine::verify_space_genesis(&genesis)?)
}

/// Verify a Space's display record against its genesis and the policy in force.
///
/// ⓘ The genesis is passed rather than a key list, so a caller cannot assemble the authority wrongly.
///
/// ⚡⚡ **No revision already held is consulted**, so two readers seeing a pair of rival revisions in
/// opposite orders admit the same pair. Which one is *current* is `space_profile_current`.
/// ⚡⚡ **`succession_json` is what keeps a name on a Space whose founder moved.** A revision below a
/// transition's pin is measured against the key that held the Space when it was written; one at or
/// above it needs the successor. ⚠ An empty list where transitions exist authorises a retired key.
///
/// ⛔⛔ **What comes back is the standing, and it is the answer rather than a note beside one.**
/// `"current"` — the key that signed this is one the account stands behind today. `"incomplete"` — the
/// Space lags its founder's identity and this revision is one the lag still dates; anything above it is
/// refused, because a key the account has retired writes exactly that. `"unknown"` — no identity line
/// was proved, so the record stands on its own signature and this says nothing about the account.
///
/// ⚡⚡ **A Space outlives its founder, so a dark identity server does not take it off the screen.** An
/// unreadable line costs the right to write, not the right to be read — see [`space_founder_key`].
///
/// ⓘ `floor_json` is what this reader has already proved (`seal_space_authority`), or absent.
#[uniffi::export]
pub fn verify_space_profile(
    profile_json: String,
    genesis_json: String,
    policy_json: Option<String>,
    succession_json: String,
    identity_json: String,
    floor_json: Option<String>,
) -> Result<String, WisyError> {
    let profile: engine::EngineSpaceProfile = parse(&profile_json)?;
    let genesis: engine::EngineSpaceGenesis = parse(&genesis_json)?;
    let policy: Option<engine::EngineSpacePolicy> =
        policy_json.as_deref().map(parse).transpose()?;
    let succession: Vec<engine::EngineSpaceFounderTransition> = parse(&succession_json)?;
    let identity: Vec<engine::EngineIdentityRecord> = parse(&identity_json)?;
    let floor: Option<engine::EngineSpaceAuthorityFloor> =
        floor_json.as_deref().map(parse).transpose()?;
    Ok(engine::verify_space_profile(
        &profile,
        &genesis,
        policy.as_ref(),
        &succession,
        &identity,
        floor.as_ref(),
    )?)
}

/// Whether a display record is a well-formed profile signed by the key it carries, and which Space it
/// names — with no genesis, no policy and nothing already held consulted.
///
/// ⚡⚡ **What lets a store hold a record it cannot yet place.** A profile can arrive before its Space's
/// genesis or before the policy authorising its signer, and refusing it then is permanent: nothing
/// re-offers a record when the thing that would have placed it turns up. ⇒ keep on this, decide on
/// `verify_space_profile`, every time it is read.
#[uniffi::export]
pub fn verify_space_profile_record(profile_json: String) -> Result<String, WisyError> {
    let profile: engine::EngineSpaceProfile = parse(&profile_json)?;
    Ok(engine::verify_space_profile_record(&profile)?)
}

/// Which of the display records held is current: the highest `seq`, ties by lowest record id.
///
/// ⓘ Returns `null` when the list is empty, so *no profile* and *a profile* stay two answers.
#[uniffi::export]
pub fn space_profile_current(held_json: String) -> Result<String, WisyError> {
    let held: Vec<engine::EngineSpaceProfile> = parse(&held_json)?;
    dump(&engine::space_profile_current(&held)?)
}

/// Verify a Space's authority record as the successor of the parent it names.
///
/// Authority is only ever handed on by somebody who already had it: the root policy is signed by the
/// genesis key, and every later one by a key its parent authorised.
///
/// ⛔⛔ **It takes every policy held, not the parent.** The founder key a link is measured against is
/// the one that held the Space *where that link sits*, so passing the parent alone forced the caller
/// to guess — and guessing the key in force today refuses a Space's whole history the moment its
/// founder hands it on.
///
/// ⓘ Answers the standing, exactly as [`verify_space_profile`] does and for the same reason.
#[uniffi::export]
pub fn verify_space_policy(
    policy_json: String,
    genesis_json: String,
    held_json: String,
    succession_json: String,
    identity_json: String,
    floor_json: Option<String>,
) -> Result<String, WisyError> {
    let policy: engine::EngineSpacePolicy = parse(&policy_json)?;
    let genesis: engine::EngineSpaceGenesis = parse(&genesis_json)?;
    let held: Vec<engine::EngineSpacePolicy> = parse(&held_json)?;
    let succession: Vec<engine::EngineSpaceFounderTransition> = parse(&succession_json)?;
    let identity: Vec<engine::EngineIdentityRecord> = parse(&identity_json)?;
    let floor: Option<engine::EngineSpaceAuthorityFloor> =
        floor_json.as_deref().map(parse).transpose()?;
    Ok(engine::verify_space_policy(
        &policy,
        &genesis,
        &held,
        &succession,
        &identity,
        floor.as_ref(),
    )?)
}

/// A display revision's own name — how a founder transition names the revision it pinned.
#[uniffi::export]
pub fn space_profile_ref(profile_json: String) -> Result<String, WisyError> {
    let profile: engine::EngineSpaceProfile = parse(&profile_json)?;
    Ok(engine::space_profile_ref(&profile)?)
}

/// Verify a founder transition as the successor of the one it names, signed by the founder in force.
///
/// ⛔⛔ The signer is compared against the **founder key alone**, never the authority set. A manager
/// who could sign one would be able to hand the Space to themselves.
#[uniffi::export]
pub fn verify_space_founder_transition(
    transition_json: String,
    genesis_json: String,
    parent_json: Option<String>,
    succession_json: String,
    identity_json: String,
) -> Result<(), WisyError> {
    let transition: engine::EngineSpaceFounderTransition = parse(&transition_json)?;
    let genesis: engine::EngineSpaceGenesis = parse(&genesis_json)?;
    let parent: Option<engine::EngineSpaceFounderTransition> =
        parent_json.as_deref().map(parse).transpose()?;
    let succession: Vec<engine::EngineSpaceFounderTransition> = parse(&succession_json)?;
    let identity: Vec<engine::EngineIdentityRecord> = parse(&identity_json)?;
    Ok(engine::verify_space_founder_transition(
        &transition,
        &genesis,
        parent.as_ref(),
        &succession,
        &identity,
    )?)
}

/// Whether a record is a well-formed founder transition signed by the key it carries, and which Space
/// it names — with no genesis and no predecessor consulted.
#[uniffi::export]
pub fn verify_space_founder_transition_record(
    transition_json: String,
) -> Result<String, WisyError> {
    let transition: engine::EngineSpaceFounderTransition = parse(&transition_json)?;
    Ok(engine::verify_space_founder_transition_record(&transition)?)
}

/// A transition's own id — what the next one names as `prev`, and the rkey it is published at.
#[uniffi::export]
pub fn space_founder_transition_id(transition_json: String) -> Result<String, WisyError> {
    let transition: engine::EngineSpaceFounderTransition = parse(&transition_json)?;
    Ok(engine::space_founder_transition_id(&transition)?)
}

/// The founder authority in force, as raw key bytes: the genesis key until a transition moves it.
///
/// ⚡⚡ **The one place this is computed.** Assembling it anywhere else authorises a retired key, and
/// the mistake makes no noise — every signature still verifies.
///
/// ⛔⛔ **`identity_json` is the founder DID's own identity records, the one continuing nothing
/// first.** It settles a Space somebody has published a rival transition to; a bare fingerprint from
/// the caller would be a value an attacker could supply just as easily.
///
/// ⛔⛔ **The *write* half of the split, so it refuses under anything but `current`.** Naming a key here
/// is naming who may sign next, and there is no honest version of that without the account's own proved
/// line. ⓘ Reading a Space does not come through here — [`verify_space_profile`] answers with its
/// standing and keeps answering when this cannot.
#[uniffi::export]
pub fn space_founder_key(
    genesis_json: String,
    held_json: String,
    identity_json: String,
    floor_json: Option<String>,
) -> Result<Vec<u8>, WisyError> {
    let genesis: engine::EngineSpaceGenesis = parse(&genesis_json)?;
    let held: Vec<engine::EngineSpaceFounderTransition> = parse(&held_json)?;
    let identity: Vec<engine::EngineIdentityRecord> = parse(&identity_json)?;
    let floor: Option<engine::EngineSpaceAuthorityFloor> =
        floor_json.as_deref().map(parse).transpose()?;
    Ok(engine::space_founder_key(
        &genesis,
        &held,
        &identity,
        floor.as_ref(),
    )?)
}

/// The succession in force, oldest first, with the standing that says whether it is finished.
///
/// ⚡⚡ **`standing` is part of the answer.** `incomplete` means the account has moved past this
/// Space: the key in force is one it has retired, so what that key wrote stands and it may write
/// nothing more until the missing transition is published.
#[uniffi::export]
pub fn space_founder_chain(
    genesis_json: String,
    held_json: String,
    identity_json: String,
    floor_json: Option<String>,
) -> Result<String, WisyError> {
    let genesis: engine::EngineSpaceGenesis = parse(&genesis_json)?;
    let held: Vec<engine::EngineSpaceFounderTransition> = parse(&held_json)?;
    let identity: Vec<engine::EngineIdentityRecord> = parse(&identity_json)?;
    let floor: Option<engine::EngineSpaceAuthorityFloor> =
        floor_json.as_deref().map(parse).transpose()?;
    dump(&engine::space_founder_chain(
        &genesis,
        &held,
        &identity,
        floor.as_ref(),
    )?)
}

/// Fold every floor held for one Space — the device's own and the durable one in the repository —
/// into the one in force, as JSON or `null`.
///
/// ⛔⛔ **Forwards only.** The copies go out of step whenever a device was offline for a transition,
/// and the *older* one is the one an attacker would rather the reader used. Each floor is placed on
/// the founder line the held records derive, and the furthest along decides.
///
/// ⛔ A floor whose key is on no version of that line is refused rather than dropped.
#[uniffi::export]
pub fn merge_space_authority_floors(
    genesis_json: String,
    policies_json: String,
    succession_json: String,
    identity_json: String,
    floors_json: String,
) -> Result<String, WisyError> {
    let genesis: engine::EngineSpaceGenesis = parse(&genesis_json)?;
    let policies: Vec<engine::EngineSpacePolicy> = parse(&policies_json)?;
    let succession: Vec<engine::EngineSpaceFounderTransition> = parse(&succession_json)?;
    let identity: Vec<engine::EngineIdentityRecord> = parse(&identity_json)?;
    let floors: Vec<engine::EngineSpaceAuthorityFloor> = parse(&floors_json)?;
    dump(&engine::merge_space_authority_floors(
        &genesis,
        &policies,
        &succession,
        &identity,
        &floors,
    )?)
}

/// Whether an authority record is a well-formed policy signed by the key it carries, and which Space
/// it names — with no genesis and no parent consulted.
///
/// ⚡⚡ **The link that lets a chain be assembled out of order.** A successor routinely arrives before
/// the parent it names, the two having been written into different repositories. Kept on this, it
/// authorises nobody until `space_policy_head` walks onto it, and the walk re-derives that from the
/// whole set rather than remembering a verdict taken when the record was first seen.
#[uniffi::export]
pub fn verify_space_policy_record(policy_json: String) -> Result<String, WisyError> {
    let policy: engine::EngineSpacePolicy = parse(&policy_json)?;
    Ok(engine::verify_space_policy_record(&policy)?)
}

/// A policy's own id — what its successor names as `prev`.
#[uniffi::export]
pub fn space_policy_id(policy_json: String) -> Result<String, WisyError> {
    let policy: engine::EngineSpacePolicy = parse(&policy_json)?;
    Ok(engine::space_policy_id(&policy)?)
}

/// The policy in force, computed from every policy held for the Space.
///
/// ⚡⚡ **A walk over the set, never a memory of arrival order.** A fork — two authorised keys both
/// answering one parent, which both of them were entitled to do — is settled identically by every
/// reader and by a rebuilt index.
///
/// ⛔⛔ **`succession_json` pins the walk.** Each founder transition names the head it happened at, and
/// that link becomes a waypoint the walk must pass through — otherwise a retired founding key could
/// fork the chain at a node where it genuinely was authority. ⚠ A waypoint that is not held answers
/// `null`, because a shorter chain is exactly what the pin refuses.
///
/// ⚠ **Under a lag the walk is bounded rather than refused.** The head a lagging Space had when it was
/// last placeable is one somebody signed while they held the Space; answering nothing there would take
/// a Space's managers away because its founder changed a key somewhere else.
#[uniffi::export]
pub fn space_policy_head(
    genesis_json: String,
    held_json: String,
    succession_json: String,
    identity_json: String,
    floor_json: Option<String>,
) -> Result<String, WisyError> {
    let genesis: engine::EngineSpaceGenesis = parse(&genesis_json)?;
    let held: Vec<engine::EngineSpacePolicy> = parse(&held_json)?;
    let succession: Vec<engine::EngineSpaceFounderTransition> = parse(&succession_json)?;
    let identity: Vec<engine::EngineIdentityRecord> = parse(&identity_json)?;
    let floor: Option<engine::EngineSpaceAuthorityFloor> =
        floor_json.as_deref().map(parse).transpose()?;
    dump(&engine::space_policy_head(
        &genesis,
        &held,
        &succession,
        &identity,
        floor.as_ref(),
    )?)
}
