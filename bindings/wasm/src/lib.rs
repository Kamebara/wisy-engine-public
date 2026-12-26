//! WebAssembly binding for the Wisy engine.
//!
//! A thin wrapper over [`wisy_engine`]: it adds no cryptography, only marshalling. The opaque
//! [`WasmEngine`] holds a [`wisy_engine::Engine`] (its private keys and epoch keys stay inside the wasm
//! linear memory and never cross to JS); calling `free()` drops it and zeroizes the held keys.
//!
//! Compound values cross as plain JS objects via `serde-wasm-bindgen`: object keys are `camelCase` and
//! byte fields are `Uint8Array`. Numbers (`epochNumber`, `pos`, `createdAt`) are plain JS `number`s —
//! all engine values are well under 2^53. Every fallible call returns a `Promise`-free `Result`, so an
//! error becomes a thrown JS `Error` whose message is the engine's fixed, secret-free string.
//!
//! The compound params/returns are typed `any` in the generated `.d.ts` for now; the web client layers
//! its own typed wrappers over this surface. The Rust DTOs in `wisy_engine::types` are the source shape.

use wasm_bindgen::prelude::*;

/// A single chat attachment. Only the encrypted blob is public.
#[wasm_bindgen]
pub struct ChatCapsule(wisy_engine::capsule::Capsule);

#[wasm_bindgen]
impl ChatCapsule {
    #[wasm_bindgen(constructor)]
    pub fn new(filename: &str, mime: &str, bytes: &[u8]) -> Result<ChatCapsule, Refusal> {
        wisy_engine::capsule::seal(filename, mime, bytes)
            .map(ChatCapsule)
            .map_err(|_| refuse("AttachmentError", "Could not seal this attachment"))
    }

    pub fn blob(&self) -> Vec<u8> {
        self.0.blob().to_vec()
    }

    /// Secret. Only for embedding in the encrypted channel body inside the worker.
    #[wasm_bindgen(js_name = privateBody)]
    pub fn private_body(&self) -> Vec<u8> {
        self.0.private_body().to_vec()
    }
}

/// Open a complete attachment in the worker after authenticating its message.
#[wasm_bindgen(js_name = openChatCapsule)]
pub fn open_chat_capsule(
    private: &[u8],
    blob: &[u8],
    filename: &str,
    mime: &str,
) -> Result<Vec<u8>, Refusal> {
    wisy_engine::capsule::open(private, blob, filename, mime)
        .map_err(|_| refuse("AttachmentError", "This attachment did not verify"))
}

use wisy_engine::{
    self as engine, EngineAcceptParams, EngineBundle, EngineChannelIdentity, EngineDeviceKey,
    EngineDeviceList, EngineDeviceRenewal, EngineEncryptedRef, EngineEnrollmentClaim,
    EngineEnrollmentGrant, EngineEpochRef, EngineForkStatement, EngineIdentityRecord,
    EngineKeyring, EngineMember, EngineProvisionParams, EngineRotationProof, EngineSealedField,
    EngineSealedGateSeed, EngineSealedMessage, EngineSharedEpoch, EngineSignedCapability,
    EngineSpaceAuthorityFloor, EngineSpaceFounderTransition, EngineSpaceFounderTransitionDraft,
    EngineSpaceGenesis, EngineSpacePolicy, EngineSpacePolicyDraft, EngineSpaceProfile,
    EngineSpaceProfileDraft, MAX_INSTANT,
};

/// An engine refusal on its way to JS, carrying a **machine-readable name** beside the sentence.
///
/// ⛔⛔ **`JsError` names everything `"Error"`, and that was this boundary's whole discriminator
/// problem.** A caller has to tell *this account's private index is sealed under a key version this
/// device does not hold* — answered by adopting the earlier key or restoring from the DNA code —
/// from *your input was malformed*, answered by discarding it. Both crossed as an `Error` whose only
/// distinguishing feature was its prose, so the web client matched a substring of the sentence: a
/// contract with a string nobody declared one over, which a reworded release breaks silently.
///
/// ⇒ every refusal now crosses as an `Error` whose **`name`** is a stable identifier. ⚡ `name` and
/// not a bespoke `code` property, because `name` is what survives `structuredClone` across a worker's
/// `postMessage` — so a client rebuilding a typed error on the page side needs no new mechanism.
///
/// ⚠ The message stays exactly what it was: the engine's fixed, secret-free sentence. It is for a
/// person, and nothing is asked to parse it.
///
/// ⛔⛔ **`Debug`, and its absence silently killed this crate's entire test module.** This type
/// replaced `JsError`, which had it; 205 `.unwrap()` sites need it, and `cargo test --workspace`
/// never compiles a `wasm32` test target — so the suite reported *0 passed* and looked green for a
/// whole release. ⚠⚠ **A harness ages silently**, and a runner that cannot build is indistinguishable
/// from a runner with nothing to do unless somebody looks at the number.
#[derive(Debug)]
pub struct Refusal(JsValue);

impl From<Refusal> for JsValue {
    fn from(r: Refusal) -> JsValue {
        r.0
    }
}

/// The refusal a JS caller receives: an `Error` with `name` set to `kind` and `message` to `said`.
fn refuse(kind: &str, said: &str) -> Refusal {
    let error = js_sys::Error::new(said);
    error.set_name(kind);
    Refusal(error.into())
}

impl From<engine::EngineError> for Refusal {
    fn from(e: engine::EngineError) -> Self {
        use engine::EngineError as E;
        // ⚠ No wildcard on the engine's own variants, so a variant added upstream without a name here
        // is a compile error in the commit that adds it rather than a refusal a client silently cannot
        // tell apart. ⓘ `EngineError` is `#[non_exhaustive]`, so one arm is still required — it is the
        // only place `"EngineError"` is produced, and reaching it means this build is older than the
        // engine it was compiled against.
        let kind = match &e {
            E::Invalid(_) => "EngineInvalidError",
            E::Crypto(_) => "EngineCryptoError",
            E::UnsupportedVersion(_) => "UnsupportedVersionError",
            E::UnsupportedAuthority(_) => "UnsupportedAuthorityError",
            E::ContestedDeviceRenewal(_) => "ContestedDeviceRenewalError",
            E::ResourceLimit(_) => "ResourceLimitError",
            E::ChannelReinitializationRequired(_) => "ChannelReinitializationRequiredError",
            E::MissingDependency(_) => "MissingDependencyError",
            E::EncryptedHistory(_) => "EncryptedHistoryError",
            E::AccountKeyVersionUnavailable(_) => "AccountKeyVersionUnavailableError",
            E::RandomnessUnavailable => "RandomnessUnavailableError",
            _ => "EngineError",
        };
        refuse(kind, &e.to_string())
    }
}

impl From<serde_wasm_bindgen::Error> for Refusal {
    fn from(e: serde_wasm_bindgen::Error) -> Self {
        // ⓘ Marshalling, not the engine: a value that would not cross the boundary at all. Named
        // apart from every engine verdict because the answer is a caller's bug, not a person's.
        refuse("EngineMarshallingError", &e.to_string())
    }
}

fn to_js<T: serde::Serialize>(value: &T) -> Result<JsValue, Refusal> {
    serde_wasm_bindgen::to_value(value).map_err(Refusal::from)
}

/// A JavaScript number arriving as an instant, or a refusal.
///
/// ⛔⛔ **`as u64` is not a conversion, it is a saturation** — and it is the only place in this binding
/// where a timestamp crosses as an `f64` rather than through serde. `NaN` and any negative both become
/// `0`, so `Date.parse` of something unparseable silently mints a device key dated 1970; anything past
/// the range clamps. Neither is visible to the engine afterwards, because by the time it sees the value
/// it is an ordinary integer that says something false.
///
/// ⚡ The bound it is measured against is [`wisy_engine::MAX_INSTANT`], the same one every reading rule
/// uses — this adds *whole, finite and not negative*, which are questions only an `f64` raises.
fn instant(ms: f64) -> Result<u64, Refusal> {
    if !(0.0..=MAX_INSTANT as f64).contains(&ms) || ms.fract() != 0.0 {
        return Err(refuse(
            "EngineInvalidError",
            "an instant must be a whole number of milliseconds this protocol can carry",
        ));
    }
    Ok(ms as u64)
}

fn from_js<T: serde::de::DeserializeOwned>(value: JsValue) -> Result<T, Refusal> {
    serde_wasm_bindgen::from_value(value).map_err(Refusal::from)
}

/// A session identity plus the epoch keys it currently holds. The private key material lives in wasm
/// memory and is never exposed to JS; `free()` drops it (zeroizing the held keys).
#[wasm_bindgen]
pub struct WasmEngine {
    inner: engine::Engine,
}

#[wasm_bindgen]
impl WasmEngine {
    /// Load an identity from the `identitySeed` half of its DNA backup: 32 bytes from which the
    /// Ed25519 signing key and the P-256 self-seal key are both derived. Throws on a wrong length.
    #[wasm_bindgen(js_name = fromIdentitySeed)]
    pub fn from_identity_seed(did: String, identity_seed: &[u8]) -> Result<WasmEngine, Refusal> {
        Ok(WasmEngine {
            inner: engine::Engine::from_identity_seed(did, identity_seed)?,
        })
    }

    /// Open a session on an **endorsed device**: this device's own seed, the account's published
    /// identity record, and the published keyring that addresses the account key to it.
    ///
    /// ⛔⛔ **No identity seed goes in and none exists here.** What this session can do is mint epochs,
    /// issue and redeem admissions, take a side in a fork, and read and write the account's own
    /// private state. What it cannot do is rewrite the identity record, endorse another device, sign
    /// anything about a Space, or reach the DNA — every one of those refuses because the key is not
    /// here, not because a flag says no.
    ///
    /// ⚠⚠ `published` must be the record fetched from the account's **own** server. This call verifies
    /// it, finds `keyId` in its device list, refuses a package that has been revoked or has expired,
    /// and refuses a seed that does not reproduce the published public halves.
    ///
    /// ⓘ Everything it needs is re-fetchable, so a reload is this call again: keep the device seed and
    /// its key id, fetch the record and the keyring, and the session comes back.
    ///
    /// ⚡ `renewals` is the successions this account publishes beside its record. A device that has
    /// carried itself forward is **not** in the record under its current key — that is what a
    /// succession is — so a reload that left this out would refuse the very device the renewal was
    /// for. Pass `[]` on an account that has never renewed anything.
    #[wasm_bindgen(js_name = fromDeviceKey)]
    pub fn from_device_key(
        published: JsValue,
        renewals: JsValue,
        key_id: String,
        device_seed: &[u8],
        keyring: JsValue,
        now_ms: f64,
    ) -> Result<WasmEngine, Refusal> {
        let published: EngineIdentityRecord = from_js(published)?;
        let renewals: Vec<EngineDeviceRenewal> = from_js(renewals)?;
        let keyring: EngineKeyring = from_js(keyring)?;
        Ok(WasmEngine {
            inner: engine::Engine::from_device_key(
                &published,
                &renewals,
                &key_id,
                device_seed,
                &keyring,
                now_ms as u64,
            )?,
        })
    }

    /// Carry **this** device's key forward, without asking the account for anything.
    ///
    /// ⚡⚡ **A device may succeed itself and may not introduce anybody**, and the difference is
    /// structural: one succession, of the key this session already holds, under the same stable
    /// device id, signed by both halves. ⛔ Revoking the identity-signed key it descends from still
    /// kills every successor it ever signed.
    ///
    /// ⚠⚠ **Store `seed` under `keyId` before publishing `renewal`.** A published succession whose
    /// seed was lost is a key every peer starts wrapping to and nobody can open, which reads from the
    /// inside exactly like the conversation going quiet.
    #[wasm_bindgen(js_name = renewDeviceKey)]
    pub fn renew_device_key(
        &mut self,
        published: JsValue,
        renewals: JsValue,
        created_at: f64,
    ) -> Result<JsValue, Refusal> {
        let published: EngineIdentityRecord = from_js(published)?;
        let renewals: Vec<EngineDeviceRenewal> = from_js(renewals)?;
        to_js(
            &self
                .inner
                .renew_device_key(&published, &renewals, instant(created_at)?)?,
        )
    }

    /// Finish the enrollment ceremony **and open the session it produced**, in one call.
    ///
    /// ⚡ The grant is the bootstrap for exactly one window: the package must be in the identity
    /// record before anybody can address a wrap to it, so between publishing the record and
    /// re-publishing the keyring the arriving device is listed and not yet addressed. From the next
    /// session on this is `fromDeviceKey`, off the published keyring.
    #[wasm_bindgen(js_name = fromDeviceEnrollment)]
    pub fn from_device_enrollment(
        staged_seed: &[u8],
        claim: JsValue,
        grant: JsValue,
        published: JsValue,
        now_ms: f64,
    ) -> Result<WasmEngine, Refusal> {
        let claim: EngineEnrollmentClaim = from_js(claim)?;
        let grant: EngineEnrollmentGrant = from_js(grant)?;
        let published: EngineIdentityRecord = from_js(published)?;
        Ok(WasmEngine {
            inner: engine::Engine::from_device_enrollment(
                staged_seed,
                &claim,
                &grant,
                &published,
                now_ms as u64,
            )?,
        })
    }

    // --- identity ----------------------------------------------------------

    /// This identity's DID.
    #[wasm_bindgen(getter)]
    pub fn did(&self) -> String {
        self.inner.did().to_string()
    }

    /// The raw uncompressed SEC1 self-seal ECDH public point (65 bytes).
    #[wasm_bindgen(js_name = ecdhPublic)]
    pub fn ecdh_public(&self) -> Vec<u8> {
        self.inner.ecdh_public()
    }

    /// The raw Ed25519 signing public key (32 bytes).
    #[wasm_bindgen(js_name = signingPublic)]
    pub fn signing_public(&self) -> Vec<u8> {
        self.inner.signing_public()
    }

    /// The three identity fingerprints.
    #[wasm_bindgen(js_name = fingerprints)]
    pub fn fingerprints(&self) -> Result<JsValue, Refusal> {
        to_js(&self.inner.fingerprints())
    }

    /// This identity's Shadow Seal (readable code + QR) to compare out of band.
    #[wasm_bindgen(js_name = shadowSeal)]
    pub fn shadow_seal(&self) -> Result<JsValue, Refusal> {
        to_js(&self.inner.shadow_seal())
    }

    // --- signed identity record --------------------------------------------

    /// Mint a device key: `{ seed, key }`.
    ///
    /// ⚠⚠ `seed` is the one secret this engine hands out and the host must store it secretly — a
    /// device key is deliberately not reachable from the DNA backup, so nothing else can reproduce it.
    ///
    /// ⚡ It crosses as a `Uint8Array` rather than a base64 string, so the host's copy is one it can
    /// overwrite. A JavaScript string cannot be: every copy of a base64 seed — the boundary's, and
    /// each one a serializer made on the way to storage — stays in the heap until a collector
    /// happens to run.
    #[wasm_bindgen(js_name = mintDeviceKey)]
    pub fn mint_device_key(
        &mut self,
        device_id: String,
        created_at: f64,
    ) -> Result<JsValue, Refusal> {
        to_js(
            &self
                .inner
                .mint_device_key(&device_id, instant(created_at)?)?,
        )
    }

    /// As an **authorised** device: take a second machine into this account.
    ///
    /// `account` is this account's own `{ did, identitySeed, vaultSeed }`, handed back in from
    /// wherever the host staged it — the engine keeps neither seed, and it checks the identity half
    /// against the identity it already is. ⚡ Both, because one of them is not an account: with the
    /// identity seed alone the new machine could sign and could not open its History Vault.
    ///
    /// `current` is the identity record read from the account's **own server**; this device must be
    /// the identity that record publishes, or it cannot take anything in.
    ///
    /// Returns `{ key, grant }`. ⚠⚠ **Publish `key` first and hand `grant` over second.** The
    /// proposing device reads the account's published record before it installs anything, so a grant
    /// delivered ahead of its package is one that will be refused.
    #[wasm_bindgen(js_name = endorseDeviceEnrollment)]
    pub fn endorse_device_enrollment(
        &self,
        keyring: JsValue,
        claim: JsValue,
        current: JsValue,
        now_ms: f64,
    ) -> Result<JsValue, Refusal> {
        let keyring: EngineKeyring = from_js(keyring)?;
        let claim: EngineEnrollmentClaim = from_js(claim)?;
        let current: EngineIdentityRecord = from_js(current)?;
        to_js(&self.inner.endorse_device_enrollment(
            &keyring,
            &claim,
            &current,
            instant(now_ms)?,
        )?)
    }

    /// Publish this account's key to exactly `recipients`, and to the account's own scalar.
    ///
    /// ⚡⚡ **The version moves only when the set loses a device**, which is derived here rather than
    /// asked of the caller — adding a device needs no new key, and withdrawing one is the whole point
    /// of drawing one. Pass `null` for `current` on an account that has no keyring yet.
    ///
    /// ⚠⚠ A new version does not reach back: what a withdrawn device already opened stays open, and
    /// epoch keys already delivered to it are rotated per channel, separately and visibly.
    ///
    /// ⚡ `renewals` keeps a device that succeeded itself addressed: its renewed key is not in the
    /// record, so a keyring built from the record alone would rotate the account key away from a
    /// browser doing exactly what it was designed to do.
    #[wasm_bindgen(js_name = addressAccountKey)]
    pub fn address_account_key(
        &self,
        current: JsValue,
        recipients: JsValue,
        renewals: JsValue,
        now_ms: f64,
    ) -> Result<JsValue, Refusal> {
        let current: Option<EngineKeyring> = from_js(current)?;
        let recipients: Vec<EngineDeviceKey> = from_js(recipients)?;
        let renewals: Vec<EngineDeviceRenewal> = from_js(renewals)?;
        to_js(&self.inner.address_account_key(
            current.as_ref(),
            &recipients,
            &renewals,
            instant(now_ms)?,
        )?)
    }

    /// Every branch of one channel whose root this session holds — what a history transfer is chosen
    /// from.
    #[wasm_bindgen(js_name = shareableHistory)]
    pub fn shareable_history(&self, channel: JsValue) -> Result<JsValue, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        to_js(&self.inner.shareable_history(&channel))
    }

    /// Wrap the roots of `branchIds` to one device this account **currently publishes**.
    ///
    /// ⛔⛔ **Enrolling a device does not give it the past, and this is the separate act that does.**
    /// It carries no identity seed, no vault seed and no account key — one epoch root per branch,
    /// addressed to one device key, useless to anybody else including this account's other devices.
    ///
    /// ⚠ Branches this session does not hold are **skipped**, so a caller comparing what it asked for
    /// against what came back is how `partial history` gets reported instead of guessed.
    #[wasm_bindgen(js_name = shareHistory)]
    pub fn share_history(
        &self,
        channel: JsValue,
        branch_ids: JsValue,
        published: JsValue,
        key_id: &str,
        now_ms: f64,
    ) -> Result<JsValue, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        let branch_ids: Vec<String> = from_js(branch_ids)?;
        let published: EngineIdentityRecord = from_js(published)?;
        to_js(&self.inner.share_history(
            &channel,
            &branch_ids,
            &published,
            key_id,
            now_ms as u64,
        )?)
    }

    /// Take up roots a sibling device shared, each against the record this engine has already
    /// accepted. Answers with the branches whose roots came up.
    #[wasm_bindgen(js_name = takeHistory)]
    pub fn take_history(&mut self, channel: JsValue, shared: JsValue) -> Result<JsValue, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        let shared: Vec<EngineSharedEpoch> = from_js(shared)?;
        to_js(&self.inner.take_history(&channel, &shared)?)
    }

    /// Withdraw one device: the record that says so and the keyring that stops addressing it, built
    /// together.
    ///
    /// ⚠⚠ **Publish the `keyring` first, then the `record`** — a record naming a version whose
    /// material does not exist yet locks out every device that is staying.
    ///
    /// ⛔ **Two of three.** Every channel the account is in still hands this device an epoch root
    /// until that channel mints a successor. That is one write per channel, on a list the client
    /// holds, and a surface that reported this call as *revoked completely* would be lying.
    #[wasm_bindgen(js_name = revokeDevice)]
    pub fn revoke_device(
        &self,
        current: JsValue,
        keyring: JsValue,
        renewals: JsValue,
        key_id: &str,
        revoked_at: f64,
        created_at: &str,
    ) -> Result<JsValue, Refusal> {
        let current: EngineIdentityRecord = from_js(current)?;
        let keyring: EngineKeyring = from_js(keyring)?;
        let renewals: Vec<EngineDeviceRenewal> = from_js(renewals)?;
        to_js(&self.inner.revoke_device(
            &current,
            &keyring,
            &renewals,
            key_id,
            revoked_at as u64,
            created_at,
        )?)
    }

    /// Take up the account key a published keyring carries, and return the version now in force.
    ///
    /// ⚡⚡ **Call this before reading or writing any account-private value once the account has a
    /// keyring.** A session that skipped it is still at version 0 — the identity-scalar key — which is
    /// right for an account that has never published one and locks every other account out of its own
    /// devices' work.
    ///
    /// ⛔ `recordKeyVersion` is the `keyVersion` off the account's **signed** identity record. A
    /// keyring below it is refused, which is what stops a host undoing a revoke by serving an older
    /// one.
    #[wasm_bindgen(js_name = adoptAccountKey)]
    pub fn adopt_account_key(
        &mut self,
        keyring: JsValue,
        record_key_version: Option<u32>,
    ) -> Result<u32, Refusal> {
        let keyring: EngineKeyring = from_js(keyring)?;
        Ok(self.inner.adopt_account_key(&keyring, record_key_version)?)
    }

    /// Take up a **past** version of the account key, so state sealed before a rotation opens again.
    ///
    /// ⚡⚡ A revoke draws a new account key; everything already sealed stays under the old one. Hand
    /// each earlier keyring in here and this session can read its own history — which is what makes a
    /// per-channel re-key after a withdrawal possible at all.
    ///
    /// ⛔ It admits a key and moves nothing: the current version is untouched, and a keyring at or
    /// above it is refused so this can never be used to walk a session backwards.
    #[wasm_bindgen(js_name = adoptPastAccountKey)]
    pub fn adopt_past_account_key(&mut self, keyring: JsValue) -> Result<u32, Refusal> {
        let keyring: EngineKeyring = from_js(keyring)?;
        Ok(self.inner.adopt_past_account_key(&keyring)?)
    }

    /// Which version of the account key this session seals and opens under.
    ///
    /// ⚠ The caller records this **outside** every sealed value — a version inside the ciphertext it
    /// selects is a version nobody can read.
    #[wasm_bindgen(js_name = accountKeyVersion)]
    pub fn account_key_version(&self) -> u32 {
        self.inner.account_key_version()
    }

    /// Every account key version this session holds, lowest first.
    ///
    /// ⓘ For saying *which* version is missing rather than that one is — a reader that refuses a
    /// field names a number, and this is what a surface compares it against.
    #[wasm_bindgen(js_name = accountKeyVersions)]
    pub fn account_key_versions(&self) -> Vec<u32> {
        self.inner.account_key_versions()
    }

    /// Whether this session holds the account's identity key rather than one device's.
    ///
    /// ⚡ For drawing a screen. ⚠ It is not the enforcement — every account-only call refuses on a
    /// device because the key is absent, not because this said so.
    #[wasm_bindgen(js_name = isAccount)]
    pub fn is_account(&self) -> bool {
        self.inner.is_account()
    }

    /// The device key id this session acts under, or `undefined` on the account itself.
    #[wasm_bindgen(js_name = actingKeyId)]
    pub fn acting_key_id(&self) -> Option<String> {
        self.inner.acting_key_id()
    }

    /// The key this session signs epochs, capabilities, redemptions and fork statements with.
    ///
    /// ⚠⚠ Not `signingPublic`, which is the **account's**. On a device these differ, and putting the
    /// account's key where this belongs names a signer that did not sign.
    #[wasm_bindgen(js_name = actingSigningPublic)]
    pub fn acting_signing_public(&self) -> Vec<u8> {
        self.inner.acting_signing_public()
    }

    /// Reproduce a device key from the seed the host stored, and hold it under `keyId`.
    ///
    /// ⚠⚠ **Returns the channels where a wrap addressed to this key would not open — do not drop it.**
    /// An epoch accepted before the key arrived unwraps here, with no call of its own to fail, so a
    /// minter who wrote this device a ciphertext that decrypts to nothing looks exactly like one who
    /// never addressed it. Each entry is `{ channel, epochId, reason }`; an empty array is ordinary.
    #[wasm_bindgen(js_name = loadDeviceKey)]
    pub fn load_device_key(&mut self, key_id: String, seed: Vec<u8>) -> Result<JsValue, Refusal> {
        to_js(&self.inner.load_device_key(&key_id, &seed)?)
    }

    /// Whether this engine can open a wrap addressed to `keyId`.
    #[wasm_bindgen(js_name = holdsDeviceKey)]
    pub fn holds_device_key(&self, key_id: String) -> bool {
        self.inner.holds_device_key(&key_id)
    }

    /// Drop one device key pair — the erasure half of D37's schedule.
    #[wasm_bindgen(js_name = forgetDeviceKey)]
    pub fn forget_device_key(&mut self, key_id: String) {
        self.inner.forget_device_key(&key_id);
    }

    /// Build and sign this identity's public crypto-identity record (fresh, un-rotated).
    ///
    /// `devices` is `{ identitySeq, keys }` — the packages from `mintDeviceKey`, and a counter that
    /// only ever climbs: an epoch that cites an older copy of this record is refused against it (D43).
    #[wasm_bindgen(js_name = signIdentityRecord)]
    pub fn sign_identity_record(
        &self,
        created_at: String,
        handle: Option<String>,
        devices: JsValue,
    ) -> Result<JsValue, Refusal> {
        let devices: EngineDeviceList = from_js(devices)?;
        to_js(
            &self
                .inner
                .sign_identity_record(&created_at, handle.as_deref(), devices)?,
        )
    }

    /// Build and sign a rotated identity record continuing from a previous identity. `rotation` is the
    /// proof from the previous identity's `attestSuccessor`.
    #[wasm_bindgen(js_name = signRotatedIdentityRecord)]
    pub fn sign_rotated_identity_record(
        &self,
        created_at: String,
        handle: Option<String>,
        rotated_at: String,
        rotation: JsValue,
        devices: JsValue,
    ) -> Result<JsValue, Refusal> {
        let rotation: EngineRotationProof = from_js(rotation)?;
        let devices: EngineDeviceList = from_js(devices)?;
        to_js(&self.inner.sign_rotated_identity_record(
            &created_at,
            handle.as_deref(),
            &rotated_at,
            rotation,
            devices,
        )?)
    }

    /// As the PREVIOUS identity, attest to a successor identity fingerprint (rotation continuity).
    #[wasm_bindgen(js_name = attestSuccessor)]
    pub fn attest_successor(
        &self,
        new_identity_fp: String,
        rotated_at: String,
    ) -> Result<JsValue, Refusal> {
        to_js(&self.inner.attest_successor(&new_identity_fp, &rotated_at)?)
    }

    // --- epoch lifecycle ---------------------------------------------------

    /// Provision a fresh epoch: wrap the root to every live device key of every member, sign the
    /// bundle, and HOLD the root. Throws if there are no members or the minter is not one of them.
    #[wasm_bindgen(js_name = provisionEpoch)]
    pub fn provision_epoch(&mut self, params: JsValue) -> Result<JsValue, Refusal> {
        let params: EngineProvisionParams = from_js(params)?;
        to_js(&self.inner.provision_epoch(params)?)
    }

    /// Accept one epoch of a channel's chain, hold its root if it addresses this device, and advance
    /// the engine's own state for the channel to it.
    ///
    /// The whole decision in one call, against the engine's own state: a genesis only where no chain
    /// exists yet, anything later only on the head this engine last accepted; every resolved identity
    /// record verified and every fact derived from it; the signing key checked against the minter's
    /// own record; device coverage and the sequence ratchet against the floor the engine itself
    /// raised; and only then a root installed. Throws (fail-closed) on any of them. Re-presenting the
    /// accepted head returns what acceptance returned.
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
    #[wasm_bindgen(js_name = acceptEpoch)]
    pub fn accept_epoch(&mut self, params: JsValue) -> Result<JsValue, Refusal> {
        let params: EngineAcceptParams = from_js(params)?;
        to_js(&self.inner.accept_epoch(params)?)
    }

    /// Where one channel's accepted chain currently ends, or `undefined` if this engine accepted none
    /// of it.
    #[wasm_bindgen(js_name = channelHead)]
    pub fn channel_head(&self, channel: JsValue) -> Result<JsValue, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        to_js(&self.inner.channel_head(&channel))
    }

    /// Sign a withdrawal: disown whatever this identity minted at the slot one record sits in, and
    /// yield to that record. Returns the signed `EngineForkStatement` to publish, and reads it into
    /// this engine's own evidence.
    ///
    /// ⚠⚠ **Irrevocable, and there is no revocation call.** It disowns the *slot* and never a named
    /// record of this minter's — a minter who published two rivals would otherwise withdraw one and
    /// keep the other.
    #[wasm_bindgen(js_name = withdrawAt)]
    pub fn withdraw_at(
        &mut self,
        channel: JsValue,
        height: u64,
        parent: Option<String>,
    ) -> Result<JsValue, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        to_js(
            &self
                .inner
                .withdraw_at(&channel, height, parent.as_deref())?,
        )
    }

    /// Sign a vote carrying one rival at a contested height. `k = ⌊n/2⌋ + 1` of them move the tip.
    #[wasm_bindgen(js_name = voteFor)]
    pub fn vote_for(&mut self, channel: JsValue, branch_id: &str) -> Result<JsValue, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        to_js(&self.inner.vote_for(&channel, branch_id)?)
    }

    /// Read somebody's withdrawal into this channel's evidence.
    ///
    /// ⚠ Three answers, not two. A statement about a record this engine has not accepted is *not yet*
    /// — fetch it and hand the same statement in again. A statement whose slot or signer the records
    /// contradict is invalid and nothing is stored.
    #[wasm_bindgen(js_name = acceptWithdrawal)]
    pub fn accept_withdrawal(&mut self, statement: JsValue) -> Result<(), Refusal> {
        let statement: EngineForkStatement = from_js(statement)?;
        Ok(self.inner.accept_withdrawal(&statement)?)
    }

    /// Read somebody's vote into this channel's evidence.
    #[wasm_bindgen(js_name = acceptVote)]
    pub fn accept_vote(&mut self, statement: JsValue) -> Result<(), Refusal> {
        let statement: EngineForkStatement = from_js(statement)?;
        Ok(self.inner.accept_vote(&statement)?)
    }

    /// Seal one channel's acceptance state to this identity, for reload after a restart. Only the same
    /// identity can load it back; an altered byte fails closed. ⚠ Authenticated, never fresh — a host
    /// that replays an older checkpoint rewinds only its own view.
    #[wasm_bindgen(js_name = exportChannelCheckpoint)]
    pub fn export_channel_checkpoint(&self, channel: JsValue) -> Result<JsValue, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        to_js(&self.inner.export_channel_checkpoint(&channel)?)
    }

    /// Move a checkpoint sealed under an older account key version onto the current one.
    ///
    /// ⚡ Does not touch the session, so it is safe to run over a whole store: a stored position is
    /// re-sealed as bytes rather than imported, and a live chain is never rolled back to it.
    #[wasm_bindgen(js_name = resealChannelCheckpoint)]
    pub fn reseal_channel_checkpoint(&self, sealed: JsValue) -> Result<JsValue, Refusal> {
        let sealed: EngineSealedField = from_js(sealed)?;
        to_js(&self.inner.reseal_channel_checkpoint(&sealed)?)
    }

    /// Load a channel's acceptance state this identity sealed earlier; returns the resumed head.
    /// Throws if the engine already holds state for the channel — an import never rolls a live chain
    /// back.
    #[wasm_bindgen(js_name = importChannelCheckpoint)]
    pub fn import_channel_checkpoint(&mut self, sealed: JsValue) -> Result<JsValue, Refusal> {
        let sealed: EngineSealedField = from_js(sealed)?;
        to_js(&self.inner.import_channel_checkpoint(&sealed)?)
    }

    /// Whether this engine currently holds the key for one channel's epoch.
    ///
    /// ⚠⚠ An epoch is named by its channel **and** its id: an `epochId` is a string its minter chooses
    /// and nothing makes it unique across channels.
    ///
    /// ⚠⚠ **Throws where two accepted records carry that `epochId`.** A minter chooses the id, so two
    /// rivals at a contested height can share one — and *which of them* is a question this engine
    /// will not answer by guessing. Use `holdsBranch` where the answer must exist.
    #[wasm_bindgen(js_name = holdsEpoch)]
    pub fn holds_epoch(&self, channel: JsValue, epoch_id: String) -> Result<bool, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        Ok(self.inner.holds_epoch(&channel, &epoch_id)?)
    }

    /// Whether the root of one **accepted record** is held, named by its branch id (`branchId`).
    #[wasm_bindgen(js_name = holdsBranch)]
    pub fn holds_branch(&self, channel: JsValue, branch_id: String) -> Result<bool, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        Ok(self.inner.holds_branch(&channel, &branch_id))
    }

    /// The code that opens one accepted record's gate — the invitation a member passes on (D32.1j).
    ///
    /// ⚡ Holding the root **is** the membership test, so there is no permission check: a non-member
    /// holds no root and gets an error. ⓘ `null` where the door is not a rotating code gate.
    ///
    /// ⛔⛔ **Never log, screenshot or persist what this returns.** It is the channel's next
    /// invitation, and one entry is exactly what it is worth.
    #[wasm_bindgen(js_name = readGateCode)]
    pub fn read_gate_code(
        &self,
        channel: JsValue,
        branch_id: String,
    ) -> Result<Option<String>, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        Ok(self.inner.read_gate_code(&channel, &branch_id)?)
    }

    /// Drop a single held epoch key and every secret derived from it (zeroized). No-op if not held.
    ///
    /// ⚠⚠ **Throws rather than doing nothing** where the `epochId` names two records: being told a
    /// key is gone when it is not is the worst answer this call can give.
    #[wasm_bindgen(js_name = forgetEpoch)]
    pub fn forget_epoch(&mut self, channel: JsValue, epoch_id: String) -> Result<(), Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        self.inner.forget_epoch(&channel, &epoch_id)?;
        Ok(())
    }

    /// Drop one **accepted record's** root and its chains, named by branch id, leaving every other
    /// branch of the channel as it was.
    #[wasm_bindgen(js_name = forgetBranch)]
    pub fn forget_branch(&mut self, channel: JsValue, branch_id: String) -> Result<(), Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        self.inner.forget_branch(&channel, &branch_id);
        Ok(())
    }

    /// Drop every held epoch key (each zeroized).
    #[wasm_bindgen(js_name = forgetAllEpochs)]
    pub fn forget_all_epochs(&mut self) {
        self.inner.forget_all_epochs();
    }

    // --- messages (v2 ratchet) --------------------------------------------

    /// Seal a message under a held epoch key. `keyId` is which of this identity's published device
    /// **key ids** is sending. Throws if the key is not held, or if the epoch has not been accepted at
    /// a record yet — a message is sealed on that record's address, so there is nothing to send on
    /// before it exists.
    ///
    /// ⚠⚠ **There is no `pos` argument any more, and there must not be.** The send counter is engine
    /// state: a caller-owned counter that restarts writes two different messages at one coordinate
    /// under one key. The position used is on the returned message.
    ///
    /// ⚠⚠ **A key id, not the `deviceId` a device was minted under.** They are different values with
    /// different lifetimes — one device keeps its `deviceId` across every key it mints — and the rule
    /// admitting a sender checks the key id the epoch's snapshot lists as live.
    ///
    /// ⚠⚠ `channelId` names the key and is deliberately **not** carried on the returned message: a
    /// channel id beside a ciphertext is the identifier `branchTag` exists to keep off a record.
    ///
    /// ⚠⚠ **No `epochId` argument either, and there must not be one.** The branch a message is sealed
    /// on is a branch id the engine derived from its own canonicalization; a caller naming an
    /// epoch was a caller choosing the key schedule its own message would be judged under, which is
    /// the input the receive side has refused since the `branchTag` selector landed (D57).
    #[wasm_bindgen(js_name = sealMessage)]
    pub fn seal_message(
        &mut self,
        channel: JsValue,
        key_id: String,
        plaintext: &[u8],
    ) -> Result<JsValue, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        to_js(&self.inner.seal_message(&channel, &key_id, plaintext)?)
    }

    /// Open a sealed message. Throws if no held root of this channel answers the tag the message was
    /// filed under, if its sender is not one the branch's signed member set names, if its position is
    /// further ahead of the chain than a chain may jump, or if authentication fails.
    ///
    /// ⚠⚠ **Takes no branch argument, and must not be given one.** The branch feeds a key derivation
    /// and the AAD, so a caller naming it would be choosing the key schedule the message is judged
    /// under rather than identifying it (D57). The engine derives it from the tag and its own key
    /// store.
    ///
    /// ⓘ Authentication comes before anything is remembered: a message that fails to open leaves the
    /// receive chain, its retained keys and every consumed position exactly as they were.
    #[wasm_bindgen(js_name = openMessage)]
    pub fn open_message(&mut self, channel: JsValue, msg: JsValue) -> Result<Vec<u8>, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        let msg: EngineSealedMessage = from_js(msg)?;
        Ok(self.inner.open_message(&channel, &msg)?)
    }

    // --- quoting across an epoch boundary ---------------------------------

    /// Seal a fragment of `parent` under the epoch `parent` itself was written in.
    ///
    /// ⚠⚠ The reply carrying it is an ordinary `sealMessage` on the current tip; this is only the
    /// quotation inside it, which stays unreadable to anybody that epoch excluded. No epoch, branch
    /// or root is named — the caller hands in the message being quoted and the engine finds the rest.
    #[wasm_bindgen(js_name = sealQuote)]
    pub fn seal_quote(
        &self,
        channel: JsValue,
        key_id: String,
        parent: JsValue,
        fragment: &[u8],
    ) -> Result<JsValue, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        let parent: EngineSealedMessage = from_js(parent)?;
        to_js(
            &self
                .inner
                .seal_quote(&channel, &key_id, &parent, fragment)?,
        )
    }

    /// Open a quoted fragment. Throws `encrypted history: …` when this device holds no key of the
    /// epoch it was written under — which a client renders as a lock rather than as a failure.
    #[wasm_bindgen(js_name = openQuote)]
    pub fn open_quote(&self, channel: JsValue, quote: JsValue) -> Result<Vec<u8>, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        let quote: wisy_engine::EngineSealedQuote = from_js(quote)?;
        Ok(self.inner.open_quote(&channel, &quote)?)
    }

    // --- metadata-privacy references --------------------------------------

    /// The per-epoch members-only channel pseudonym for a held epoch. Throws if the key is not held.
    #[wasm_bindgen(js_name = channelTag)]
    pub fn channel_tag(&self, channel: JsValue, epoch_id: String) -> Result<String, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        Ok(self.inner.channel_tag(&channel, &epoch_id)?)
    }

    /// Found a Space: draw its entropy, sign its genesis, and return the record to publish.
    ///
    /// ⚡ The nonce is the engine's, not the caller's — it is what separates two Spaces one account
    /// founds in the same second, and a host that could supply it could supply a constant.
    #[wasm_bindgen(js_name = foundSpace)]
    pub fn found_space(&self, created_at: String) -> Result<JsValue, Refusal> {
        to_js(&self.inner.found_space(&created_at)?)
    }

    /// Sign a Space's display record under this identity's key.
    ///
    /// ⚠ Does not check that this identity is authorised — nothing here can. `verifySpaceProfile` is
    /// what decides, and every reader applies it, including this author's own next session.
    #[wasm_bindgen(js_name = signSpaceProfile)]
    pub fn sign_space_profile(&self, draft: JsValue) -> Result<JsValue, Refusal> {
        let draft: EngineSpaceProfileDraft = from_js(draft)?;
        to_js(&self.inner.sign_space_profile(&draft)?)
    }

    /// Sign a Space's authority record — which keys may speak for it — under this identity's key.
    #[wasm_bindgen(js_name = signSpacePolicy)]
    pub fn sign_space_policy(&self, draft: JsValue) -> Result<JsValue, Refusal> {
        let draft: EngineSpacePolicyDraft = from_js(draft)?;
        to_js(&self.inner.sign_space_policy(&draft)?)
    }

    /// Sign a step of a Space's **founding** authority onto a successor key.
    ///
    /// ⛔⛔ **A move, not an addition.** Once the result is published, the key that signed it is
    /// retired and only the successor may sign what comes next — including the next transition. There
    /// is no undo, and a surface offering this owes somebody that sentence before the press.
    ///
    /// ⚡ It exists because an account can move its identity to a new key. Channels follow, because
    /// they are addressed by DID; a Space is addressed by key, and without this record its founder
    /// would arrive on the new machine unable to touch it ever again.
    ///
    /// ⚠ **What comes back is half a record.** `nextSignature` is zero-filled until the receiving
    /// device has run `acceptSpaceFounderTransition` over these exact fields, and every reader
    /// refuses it until then.
    #[wasm_bindgen(js_name = signSpaceFounderTransition)]
    pub fn sign_space_founder_transition(&self, draft: JsValue) -> Result<JsValue, Refusal> {
        let draft: EngineSpaceFounderTransitionDraft = from_js(draft)?;
        to_js(&self.inner.sign_space_founder_transition(&draft)?)
    }

    /// Accept a founder transition under the key it hands the Space's authority to.
    ///
    /// ⛔⛔ **The half that makes it a decision rather than a proposal.** The retiring key signs a
    /// *position* — which policy link and which display revision the transition pins, and the seq
    /// from which the old key may sign nothing more — and a key the account has retired can sign any
    /// number of positions and grind their ids. This says *this exact one*.
    ///
    /// ⚠ Not a rubber stamp of a name: a surface offering it owes the person the fields.
    #[wasm_bindgen(js_name = acceptSpaceFounderTransition)]
    pub fn accept_space_founder_transition(&self, transition: JsValue) -> Result<JsValue, Refusal> {
        let transition: EngineSpaceFounderTransition = from_js(transition)?;
        to_js(&self.inner.accept_space_founder_transition(&transition)?)
    }

    /// Seal what this reader has **proved** about a Space's founding authority.
    ///
    /// ⛔⛔ **Only ever written from a reading that stands `current`** — a floor written under a lag
    /// would pin a key the account had already retired, by the reader's own hand.
    ///
    /// ⚡ A shortcut, never an authority: the signed history stays the fallback, and what this buys is
    /// that the fallback cannot be a *downgrade*. A repository that stops serving a transition it once
    /// served has un-settled a succession, and without this the reader drops straight back onto the key
    /// that transition retired.
    #[wasm_bindgen(js_name = sealSpaceAuthority)]
    pub fn seal_space_authority(
        &self,
        genesis: JsValue,
        profiles: JsValue,
        policies: JsValue,
        succession: JsValue,
        identity: JsValue,
    ) -> Result<JsValue, Refusal> {
        let genesis: EngineSpaceGenesis = from_js(genesis)?;
        let profiles: Vec<EngineSpaceProfile> = from_js(profiles)?;
        let policies: Vec<EngineSpacePolicy> = from_js(policies)?;
        let succession: Vec<EngineSpaceFounderTransition> = from_js(succession)?;
        let identity: Vec<EngineIdentityRecord> = from_js(identity)?;
        to_js(&self.inner.seal_space_authority(
            &genesis,
            &profiles,
            &policies,
            &succession,
            &identity,
        )?)
    }

    /// Move a floor this identity sealed under an older account key version onto the current one.
    ///
    /// ⛔ It re-seals what it opened, never what it was handed, so a substituted floor is a refusal
    /// rather than a floor of somebody else's choosing.
    #[wasm_bindgen(js_name = resealSpaceAuthority)]
    pub fn reseal_space_authority(&self, field: JsValue) -> Result<JsValue, Refusal> {
        let field: EngineSealedField = from_js(field)?;
        to_js(&self.inner.reseal_space_authority(&field)?)
    }

    /// Open a floor this identity sealed earlier. ⚠ Fails closed on another identity's and on any
    /// altered byte — a floor a host could write would be a host choosing which revisions a retired
    /// key gets to have signed.
    #[wasm_bindgen(js_name = openSpaceAuthority)]
    pub fn open_space_authority(&self, field: JsValue) -> Result<JsValue, Refusal> {
        let field: EngineSealedField = from_js(field)?;
        to_js(&self.inner.open_space_authority(&field)?)
    }

    /// Take up a floor the **previous** identity proved, on the handover that proves it was this one's.
    ///
    /// ⛔⛔ The one moment a floor is not re-derived, so what carries it is the identity pair the
    /// transfer itself stands on. A blob handed over by a host is a host raising a floor, and a raised
    /// floor admits revisions a retired key signed — so `previous`/`next` must prove the succession
    /// **and** name this engine as the successor.
    #[wasm_bindgen(js_name = adoptSpaceAuthority)]
    pub fn adopt_space_authority(
        &self,
        floor: JsValue,
        previous: JsValue,
        next: JsValue,
    ) -> Result<JsValue, Refusal> {
        let floor: EngineSpaceAuthorityFloor = from_js(floor)?;
        let previous: EngineIdentityRecord = from_js(previous)?;
        let next: EngineIdentityRecord = from_js(next)?;
        to_js(&self.inner.adopt_space_authority(&floor, &previous, &next)?)
    }

    /// Every branch of this channel the engine can read, as `{ branchId, epochId, epochNumber,
    /// channelTag, branchTag }` — what to ask an index for, and what its answers will be filed under.
    ///
    /// ⚠ Read-only in both directions: no call takes a tag or a branch id back. Sealing reads the
    /// canonical tip and opening selects by matching, exactly as before.
    #[wasm_bindgen(js_name = readableBranchRoutes)]
    pub fn readable_branch_routes(&self, channel: JsValue) -> Result<JsValue, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        to_js(&self.inner.readable_branch_routes(&channel))
    }

    /// Encrypt a channel reference under a held epoch key → opaque blob for a public record.
    #[wasm_bindgen(js_name = encryptEpochRef)]
    pub fn encrypt_epoch_ref(
        &self,
        channel: JsValue,
        epoch_id: String,
        reference: JsValue,
    ) -> Result<JsValue, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        let reference: EngineEpochRef = from_js(reference)?;
        to_js(
            &self
                .inner
                .encrypt_epoch_ref(&channel, &epoch_id, &reference)?,
        )
    }

    /// Recover a channel reference from a held epoch key. Throws if not held or the blob is malformed.
    #[wasm_bindgen(js_name = decryptEpochRef)]
    pub fn decrypt_epoch_ref(
        &self,
        channel: JsValue,
        epoch_id: String,
        env: JsValue,
    ) -> Result<JsValue, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        let env: EngineEncryptedRef = from_js(env)?;
        to_js(&self.inner.decrypt_epoch_ref(&channel, &epoch_id, &env)?)
    }

    /// Seal a short value — a channel address — so only this identity can read it back. Keyed on the
    /// identity scalar, so it survives a DNA restore onto another machine.
    ///
    /// ⚠ Fresh bytes on every call over identical input: compare this field's presence, not its value.
    #[wasm_bindgen(js_name = sealSelfIndex)]
    pub fn seal_self_index(&self, plaintext: String) -> Result<JsValue, Refusal> {
        to_js(&self.inner.seal_self_index(&plaintext)?)
    }

    /// Recover a value sealed to this identity. Throws under another identity's key, which is an
    /// ordinary answer when sweeping a repository — not every record on it was sealed by this scalar.
    #[wasm_bindgen(js_name = openSelfIndex)]
    pub fn open_self_index(&self, field: JsValue) -> Result<String, Refusal> {
        let field: EngineSealedField = from_js(field)?;
        Ok(self.inner.open_self_index(&field)?)
    }

    // ⛔⛔ **The admission gates stood here: `buildEpochCodeGate`, `redeemEpochCodeGate`,
    // `wrapEpochForGate`, `redeemQuestionGate` and `createQuestionGate`.** Every one of them moved an
    // **epoch key** to somebody who typed a secret, which is the arrangement D32.1a reversed: a gate
    // authorises entry and delivers no key. What passing a gate buys now is one signed capability to
    // mint the *next* epoch — membership from the next height, and not one message of what came before.
    //
    // ⚠ A v4 gate reaching this build is refused for its **shape**, in `acceptEpoch`, before any
    // signature is looked at.

    /// Issue an admission capability as an inviting member, signed with this identity's own key.
    ///
    /// ⚡ The issuer is **not** a parameter — it is this engine's DID and current signing fingerprint.
    /// `previous` is the record the issuer is reading; `channel` states the founder half, which no
    /// bundle names.
    #[wasm_bindgen(js_name = issueInviteCapability)]
    pub fn issue_invite_capability(
        &self,
        channel: JsValue,
        previous: JsValue,
        joiner_did: String,
        not_before: u64,
        not_after: u64,
    ) -> Result<JsValue, Refusal> {
        let channel: EngineChannelIdentity = from_js(channel)?;
        let previous: EngineBundle = from_js(previous)?;
        to_js(&self.inner.issue_invite_capability(
            &channel,
            &previous,
            &joiner_did,
            not_before,
            not_after,
        )?)
    }

    /// Spend a capability at exactly one transition, signed with this identity's own key.
    ///
    /// ⚡⚡ The joiner signs their own arrival: a capability naming somebody else is refused here.
    /// `members` is the same list that goes to `provisionEpoch`, and the member-set hash the
    /// redemption names is computed from it.
    #[wasm_bindgen(js_name = redeemCapability)]
    pub fn redeem_capability(
        &self,
        capability: JsValue,
        previous: JsValue,
        members: JsValue,
    ) -> Result<JsValue, Refusal> {
        let capability: EngineSignedCapability = from_js(capability)?;
        let previous: EngineBundle = from_js(previous)?;
        let members: Vec<EngineMember> = from_js(members)?;
        to_js(
            &self
                .inner
                .redeem_capability(&capability, &previous, &members)?,
        )
    }
}

// --- free functions --------------------------------------------------------

/// The rules a new channel is created with — so a caller says what it wants to differ, not all seven.
#[wasm_bindgen(js_name = defaultPolicy)]
pub fn default_policy() -> Result<JsValue, Refusal> {
    to_js(&engine::default_policy())
}

/// Create a channel gate: `{ gate, sealedSeed }`. `kind` is `epoch-code` or `question`.
///
/// ⛔ The seed signs admissions and opens nothing — no epoch key is reachable from it, ever.
#[wasm_bindgen(js_name = createGate)]
pub fn create_gate(kind: String, secret: String) -> Result<JsValue, Refusal> {
    to_js(&engine::create_gate(&kind, &secret)?)
}

/// Issue a capability under a channel's gate: open the sealed seed with the secret, sign one `admit`
/// for one joiner, and drop the seed.
///
/// ⚡ No engine and no membership — a gate is a key, so whoever holds the secret can issue. ⛔ The seed
/// itself never crosses this boundary.
#[wasm_bindgen(js_name = issueGateCapability)]
pub fn issue_gate_capability(
    channel: JsValue,
    previous: JsValue,
    sealed_seed: JsValue,
    secret: String,
    joiner_did: String,
    not_before: u64,
    not_after: u64,
) -> Result<JsValue, Refusal> {
    let channel: EngineChannelIdentity = from_js(channel)?;
    let previous: EngineBundle = from_js(previous)?;
    // ⓘ Optional since D32.1j: a code gate publishes its own envelope on the epoch record, so this
    // argument is what a **question** gate still needs and nothing else supplies it.
    let sealed: Option<EngineSealedGateSeed> = from_js(sealed_seed)?;
    to_js(&engine::issue_gate_capability(
        &channel,
        &previous,
        sealed.as_ref(),
        &secret,
        &joiner_did,
        not_before,
        not_after,
    )?)
}

/// Why this capability could not be carried into an epoch minted on `previous` at `at`, or `null`
/// when nothing about the capability itself stands in the way.
///
/// ⚡⚡ For choosing which of the invitations in hand is worth spending — a joiner can hold several,
/// and picking the first found lets a dud shadow one that works.
///
/// ⛔⛔ **Not an acceptance verdict.** It sees no redemption, no predecessor branch id, no height and
/// no resulting membership, because none of them exists yet when the question is asked.
/// `acceptEpoch` is the whole verdict, and every reader applies it afterwards.
///
/// ⚠ `issuer` is the issuing member's identity record — absent, or one that does not verify, is a
/// **refusal** for an invite capability. Ignored for a gate, whose issuer is a key the signed policy
/// already publishes.
#[wasm_bindgen(js_name = capabilityRefusal)]
pub fn capability_refusal(
    channel: JsValue,
    previous: JsValue,
    capability: JsValue,
    issuer: JsValue,
    at: u64,
) -> Result<JsValue, Refusal> {
    let channel: EngineChannelIdentity = from_js(channel)?;
    let previous: EngineBundle = from_js(previous)?;
    let capability: EngineSignedCapability = from_js(capability)?;
    let issuer: Option<EngineIdentityRecord> = from_js(issuer)?;
    to_js(&engine::capability_refusal(
        &channel,
        &previous,
        &capability,
        issuer.as_ref(),
        at,
    )?)
}

/// Verify a public crypto-identity record end to end (fingerprint consistency, own signature, and the
/// rotation proof if present). Returns the verified fingerprints; throws if verification fails.
#[wasm_bindgen(js_name = verifyIdentityRecord)]
pub fn verify_identity_record(record: JsValue) -> Result<JsValue, Refusal> {
    let record: EngineIdentityRecord = from_js(record)?;
    to_js(&engine::verify_identity_record(&record)?)
}

/// Every device key a verified identity record and its published successions resolve to — plus, in
/// their own fields, the devices whose succession is **unresolved** and the ones that were refused.
///
/// ⚡⚡ **What a device list must be built from, and the reason is that `keys` alone cannot say
/// *contested*.** A device with two genuine successors carries no key at all, so a list built from
/// keys shows it as absent — which reads as expired or offline, invites the one useless response,
/// and names the wrong party. ⇒ `contested` is a field, and the row it produces is its own state.
///
/// ⓘ Also the honest way to read a refused session: when opening under a device key fails, ask this
/// what the account actually published rather than matching on an error string.
#[wasm_bindgen(js_name = resolveDeviceKeys)]
pub fn resolve_device_keys(record: JsValue, renewals: JsValue) -> Result<JsValue, Refusal> {
    let record: EngineIdentityRecord = from_js(record)?;
    let renewals: Vec<EngineDeviceRenewal> = from_js(renewals)?;
    to_js(&engine::resolve_device_keys(&record, &renewals)?)
}

/// The record id of a verified identity record — what a minter cites about a member, and what every
/// reader derives for itself when it checks that citation (D64).
///
/// ⚠⚠ **It is a name for what the author signed, and never the address the record was fetched at.**
/// An address is chosen by whoever serves the bytes, so comparing one made two honest readers of the
/// same record disagree — and, on the epoch side, made one signed record at two addresses read as two.
/// ⓘ There is no way to get one without verifying: an id over bytes nobody checked would name nothing.
#[wasm_bindgen(js_name = identityRecordId)]
pub fn identity_record_id(record: JsValue) -> Result<String, Refusal> {
    let record: EngineIdentityRecord = from_js(record)?;
    Ok(engine::verified_record_id(&record)?)
}

/// The branch id of one epoch bundle — the name every call that speaks *about* a record takes: which
/// rival to vote for, whether a root is held, which branch to forget (D64).
///
/// ⚡ Computed here from a bundle the caller already holds, so two callers with one signed record get
/// one answer. ⓘ A chain's *predecessor* needs no call: it is `channelHead().branchId`.
#[wasm_bindgen(js_name = branchId)]
pub fn branch_id(bundle: JsValue) -> Result<String, Refusal> {
    let bundle: engine::EngineBundle = from_js(bundle)?;
    Ok(engine::branch_id(&bundle)?)
}

/// Verify that `next` is the identity `previous` handed over to. Returns `next`'s fingerprints; throws
/// if either record is invalid, they are not one account, or the previous identity's own key did not
/// attest to exactly this succession.
///
/// ⚠⚠ **Use this, never four checks of your own.** A single record cannot prove a succession: anyone
/// can sign a valid rotation proof with their own key and write somebody else's fingerprint beside it.
/// Only the previous record carries the keys that fingerprint is computed from.
#[wasm_bindgen(js_name = verifyIdentitySuccessor)]
pub fn verify_identity_successor(previous: JsValue, next: JsValue) -> Result<JsValue, Refusal> {
    let previous: EngineIdentityRecord = from_js(previous)?;
    let next: EngineIdentityRecord = from_js(next)?;
    to_js(&engine::verify_identity_successor(&previous, &next)?)
}

/// Verify a signed epoch bundle: its member set and wrap list hash to the values the header claims,
/// and the provisioner's signature covers that header. Throws if any of it fails.
///
/// ⚠ Cryptography, not authorization — it proves the bundle is intact and that whoever holds
/// `signingPublicKey` produced it. Whether that key belongs to `createdBy`, and whether `createdBy`
/// was entitled to mint this epoch, is the caller's decision against the previous epoch's member set.
#[wasm_bindgen(js_name = verifyEpochBundle)]
pub fn verify_epoch_bundle(bundle: JsValue) -> Result<(), Refusal> {
    let bundle: EngineBundle = from_js(bundle)?;
    engine::verify_epoch_bundle(&bundle)?;
    Ok(())
}

/// What the chain rule alone says about `next` following `previous` — structure, and **not a security
/// verdict**. Returns `{ added, removed }`, both DID-sorted; throws the objection otherwise.
///
/// ⛔ **It was called `verifyEpochTransition`, and the name promised more than it does.** It
/// **authenticates no admission exhibit**: under `gated` a forged capability whose every structural
/// field is right passes here. ⚠ Not for want of the gate key — the predecessor's signed policy carries
/// it. What this form has no route to is the **joiner's** identity, and the redemption is signed by the
/// joiner, so the pair can never both be checked; a half-checked exhibit reads like a checked one, so it
/// claims none of it. `Engine.acceptEpoch` is the only complete acceptance verdict, and a caller
/// deciding whether to trust an epoch wants that one.
///
/// What this does establish: both bundles verify against their own signatures and digests, the height
/// follows, the minter is somebody the predecessor's signed member set names, no role was restated,
/// and the door's structural obligations are met. It verifies both bundles itself, so a caller cannot
/// forget to.
///
/// ⚠ `removed` is reported, never validated — this layer cannot tell a departure from an outage.
///
/// `creatorDid` is the channel's creator — the DID `mayMint`/`mayAdmit: creator` are measured
/// against. A caller walking a chain already holds it from `verifyEpochGenesis`.
#[wasm_bindgen(js_name = inspectEpochTransition)]
pub fn inspect_epoch_transition(
    previous: JsValue,
    next: JsValue,
    creator_did: String,
) -> Result<JsValue, Refusal> {
    let previous: EngineBundle = from_js(previous)?;
    let next: EngineBundle = from_js(next)?;
    to_js(&engine::inspect_epoch_transition(
        &previous,
        &next,
        &creator_did,
    )?)
}

/// Whether a channel's first epoch is one a chain may start from: minted by the channel's creator,
/// and naming them. Throws otherwise.
#[wasm_bindgen(js_name = verifyEpochGenesis)]
pub fn verify_epoch_genesis(first: JsValue, creator_did: String) -> Result<(), Refusal> {
    let first: EngineBundle = from_js(first)?;
    engine::verify_epoch_genesis(&first, &creator_did)?;
    Ok(())
}

/// Seal one display field of a channel record (name, description, tags, note) under the
/// channelId-derived key — the `{ iv, ciphertext }` to store on the record.
///
/// ⚠ Metadata privacy, not message secrecy: anyone holding the record can open it.
#[wasm_bindgen(js_name = sealChannelField)]
pub fn seal_channel_field(channel_id: String, plaintext: String) -> Result<JsValue, Refusal> {
    to_js(&engine::seal_channel_field(&channel_id, &plaintext)?)
}

/// Recover one sealed display field. Fails on a wrong channelId or tampered bytes — to a caller both
/// mean "a channel this record cannot name".
#[wasm_bindgen(js_name = openChannelField)]
pub fn open_channel_field(channel_id: String, field: JsValue) -> Result<String, Refusal> {
    let field: EngineSealedField = from_js(field)?;
    Ok(engine::open_channel_field(&channel_id, &field)?)
}

/// The per-channel opaque reference (participant-derivable, key-free). Takes the channel's founder as
/// well as its rkey — an rkey is unique in one repository and this is a global address (D10).
#[wasm_bindgen(js_name = deriveChannelRef)]
pub fn derive_channel_ref(channel: JsValue) -> Result<String, Refusal> {
    let channel: EngineChannelIdentity = from_js(channel)?;
    Ok(engine::derive_channel_ref(&channel))
}

/// The opaque per-(channel, invitee) reference (key-free).
#[wasm_bindgen(js_name = deriveInviteeRef)]
pub fn derive_invitee_ref(channel: JsValue, invitee_did: String) -> Result<String, Refusal> {
    let channel: EngineChannelIdentity = from_js(channel)?;
    Ok(engine::derive_invitee_ref(&channel, &invitee_did))
}

/// Every domain-separating string in the protocol, rendered over fixed inputs: one
/// `{ name, feeds, introducedIn, bytesHex }` per registry row.
///
/// ⚡ Takes nothing and cannot fail. It is the surface a fifth implementation is held to, and the only
/// vector here that is per-string rather than per-operation.
#[wasm_bindgen(js_name = conformanceCatalog)]
pub fn conformance_catalog() -> Result<JsValue, Refusal> {
    to_js(&engine::conformance_catalog())
}

/// The signing-authority rule this build stamps on what a device signs.
///
/// ⓘ For **reporting** which rule a record was written under. Nothing takes it as an argument: the
/// declaration follows from which kind of session signed, and never from a caller's choice.
#[wasm_bindgen(js_name = authorityVersion)]
pub fn authority_version() -> u16 {
    engine::AUTHORITY_VERSION
}

/// The whole signing-authority compatibility statement, as
/// `{ declared?, signers, olderReader, thisReader }[]`.
#[wasm_bindgen(js_name = authorityCompatibility)]
pub fn authority_compatibility() -> Result<JsValue, Refusal> {
    to_js(&engine::authority_compatibility())
}

/// Draw a fresh account under `did`: `{ did, identitySeed, vaultSeed }`.
///
/// ⚠⚠ Both seeds are secrets. `identitySeed` goes to `fromIdentitySeed` and is what this device keeps;
/// the whole value goes to `encodeDna` once, for a person to write down.
#[wasm_bindgen(js_name = createDna)]
pub fn create_dna(did: String) -> Result<JsValue, Refusal> {
    to_js(&engine::create_dna(&did)?)
}

/// Write the `WISY-KEY-2.` code a person keeps. ⚠⚠ The returned string is the account.
#[wasm_bindgen(js_name = encodeDna)]
pub fn encode_dna(dna: JsValue) -> Result<String, Refusal> {
    let dna: engine::EngineDna = from_js(dna)?;
    Ok(engine::encode_dna(&dna)?)
}

/// Read a DNA code back. A `WISY-KEY-1` code throws `unsupported protocol version: 1` — it is a real
/// backup in the key model protocol 5 replaced, and there is no migration.
#[wasm_bindgen(js_name = decodeDna)]
pub fn decode_dna(code: String) -> Result<JsValue, Refusal> {
    to_js(&engine::decode_dna(&code)?)
}

/// As the **proposing** device: stage a device key here and make the request to carry.
///
/// Returns `{ seed, claim }`. ⚠⚠ `seed` is the secret to stage in the host's own store — an ordinary
/// device seed, unreachable from any backup. ⛔ `claim` is the value a person shows on a screen and it
/// carries no secret at all; do not put the seed anywhere near it.
///
/// ⓘ Free rather than a method, because the machine calling it has no identity yet — which is the
/// whole of the problem this ceremony solves.
#[wasm_bindgen(js_name = beginDeviceEnrollment)]
pub fn begin_device_enrollment(
    did: String,
    device_id: String,
    now_ms: f64,
) -> Result<JsValue, Refusal> {
    to_js(&engine::begin_device_enrollment(
        &did,
        &device_id,
        instant(now_ms)?,
    )?)
}

/// As the **proposing** device, once the account has published: check everything and hand back what
/// to install.
///
/// `published` must be the identity record this device read from the account's own server — it is the
/// one input that did not arrive down the hand-carried path, and therefore the one that turns
/// *somebody answered me* into *the account took me in*.
///
/// Returns `{ deviceId, keyId, account }`, where `account` is a DNA — the same `{ did, identitySeed,
/// vaultSeed }` `decodeDna` hands back. ⚠⚠ **It is the account**: store it exactly where a restored
/// one goes, on the same terms and with the same rule about never logging it, and load the staged
/// device seed under `keyId`.
#[wasm_bindgen(js_name = completeDeviceEnrollment)]
pub fn complete_device_enrollment(
    staged_seed: &[u8],
    claim: JsValue,
    grant: JsValue,
    published: JsValue,
    now_ms: f64,
) -> Result<JsValue, Refusal> {
    let claim: EngineEnrollmentClaim = from_js(claim)?;
    let grant: EngineEnrollmentGrant = from_js(grant)?;
    let published: EngineIdentityRecord = from_js(published)?;
    to_js(&engine::complete_device_enrollment(
        staged_seed,
        &claim,
        &grant,
        &published,
        instant(now_ms)?,
    )?)
}

/// Verify a Space's genesis record and return the `spaceId` it derives to.
///
/// ⚡⚡ **The whole of what a replica has to satisfy, and it asks nobody anything.** A Space's id is a
/// hash of the bytes its founder signed, so a copy found in a stranger's repository derives the same
/// id as the founder's own — which is what lets a Space outlive the account that made it.
#[wasm_bindgen(js_name = verifySpaceGenesis)]
pub fn verify_space_genesis(genesis: JsValue) -> Result<String, Refusal> {
    let genesis: EngineSpaceGenesis = from_js(genesis)?;
    Ok(engine::verify_space_genesis(&genesis)?)
}

/// Verify a Space's display record against its genesis and the policy in force.
///
/// ⓘ The genesis is passed rather than a key list, so a caller cannot assemble the authority wrongly.
///
/// ⚡⚡ **No revision already held is consulted**, so two readers seeing a pair of rival revisions in
/// opposite orders admit the same pair. Which one is *current* is `spaceProfileCurrent`.
/// ⚡⚡ **`succession` is what keeps a name on a Space whose founder moved.** A revision below a
/// transition's pin is measured against the key that held the Space when it was written; one at or
/// above it needs the successor. ⚠ Passing an empty list where transitions exist authorises a retired
/// key — it is a fact about the set, and a caller that has not read them has not read the Space.
///
/// ⛔⛔ **What comes back is the standing, and it is the answer rather than a note beside one.**
/// `"current"` — the key that signed this is one the account stands behind today. `"incomplete"` — the
/// Space lags its founder's identity, and this revision is one the lag still dates; anything above it
/// is refused here, because a key the account has retired writes exactly that. `"unknown"` — no
/// identity line was proved, so the record stands on its own signature and this says nothing about the
/// account. ⚠ Rendering `unknown` as settled is a claim the engine did not make.
///
/// ⚡⚡ **A Space outlives its founder, so a dark identity server does not take it off the screen.**
/// What an unreadable line costs is the right to write, not the right to be read — see
/// `spaceFounderKey`.
///
/// ⓘ `floor` is what this reader has already proved (`sealSpaceAuthority`), or `null`. It grants
/// nothing; it stops a repository that withholds a transition walking this reader back onto the key
/// that transition retired.
#[wasm_bindgen(js_name = verifySpaceProfile)]
pub fn verify_space_profile(
    profile: JsValue,
    genesis: JsValue,
    policy: JsValue,
    succession: JsValue,
    identity: JsValue,
    floor: JsValue,
) -> Result<String, Refusal> {
    let profile: EngineSpaceProfile = from_js(profile)?;
    let genesis: EngineSpaceGenesis = from_js(genesis)?;
    let policy: Option<EngineSpacePolicy> = from_js(policy)?;
    let succession: Vec<EngineSpaceFounderTransition> = from_js(succession)?;
    let identity: Vec<EngineIdentityRecord> = from_js(identity)?;
    let floor: Option<EngineSpaceAuthorityFloor> = from_js(floor)?;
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
/// ⚡⚡ **What lets a reader hold a record it cannot yet place.** A profile can arrive before its
/// Space's genesis or before the policy authorising its signer, and refusing it then is permanent:
/// nothing re-offers a record when the thing that would have placed it turns up. ⇒ keep on this,
/// decide on `verifySpaceProfile`, every time it is read.
#[wasm_bindgen(js_name = verifySpaceProfileRecord)]
pub fn verify_space_profile_record(profile: JsValue) -> Result<String, Refusal> {
    let profile: EngineSpaceProfile = from_js(profile)?;
    Ok(engine::verify_space_profile_record(&profile)?)
}

/// Which of the display records held is current: the highest `seq`, ties by lowest record id.
#[wasm_bindgen(js_name = spaceProfileCurrent)]
pub fn space_profile_current(held: JsValue) -> Result<JsValue, Refusal> {
    let held: Vec<EngineSpaceProfile> = from_js(held)?;
    to_js(&engine::space_profile_current(&held)?)
}

/// Verify a Space's authority record as the successor of the parent it names.
///
/// Authority is only ever handed on by somebody who already had it: the root policy is signed by the
/// genesis key, and every later one by a key its parent authorised.
///
/// ⛔⛔ **It takes every policy held, not the parent.** The founder key a link is measured against is
/// the one that held the Space *where that link sits* — so passing the parent alone forced the caller
/// to guess, and guessing the key in force today refuses a Space's entire history the moment its
/// founder hands it on.
///
/// ⓘ Answers the standing, exactly as `verifySpaceProfile` does and for the same reason.
#[wasm_bindgen(js_name = verifySpacePolicy)]
pub fn verify_space_policy(
    policy: JsValue,
    genesis: JsValue,
    held: JsValue,
    succession: JsValue,
    identity: JsValue,
    floor: JsValue,
) -> Result<String, Refusal> {
    let policy: EngineSpacePolicy = from_js(policy)?;
    let genesis: EngineSpaceGenesis = from_js(genesis)?;
    let held: Vec<EngineSpacePolicy> = from_js(held)?;
    let succession: Vec<EngineSpaceFounderTransition> = from_js(succession)?;
    let identity: Vec<EngineIdentityRecord> = from_js(identity)?;
    let floor: Option<EngineSpaceAuthorityFloor> = from_js(floor)?;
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
#[wasm_bindgen(js_name = spaceProfileRef)]
pub fn space_profile_ref(profile: JsValue) -> Result<String, Refusal> {
    let profile: EngineSpaceProfile = from_js(profile)?;
    Ok(engine::space_profile_ref(&profile)?)
}

/// Verify a founder transition as the successor of the one it names, signed by the founder in force.
///
/// ⛔⛔ The signer is compared against the **founder key alone**, never the authority set. A manager
/// who could sign one would be able to hand the Space to themselves.
#[wasm_bindgen(js_name = verifySpaceFounderTransition)]
pub fn verify_space_founder_transition(
    transition: JsValue,
    genesis: JsValue,
    parent: JsValue,
    succession: JsValue,
    identity: JsValue,
) -> Result<(), Refusal> {
    let transition: EngineSpaceFounderTransition = from_js(transition)?;
    let genesis: EngineSpaceGenesis = from_js(genesis)?;
    let parent: Option<EngineSpaceFounderTransition> = from_js(parent)?;
    let succession: Vec<EngineSpaceFounderTransition> = from_js(succession)?;
    let identity: Vec<EngineIdentityRecord> = from_js(identity)?;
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
#[wasm_bindgen(js_name = verifySpaceFounderTransitionRecord)]
pub fn verify_space_founder_transition_record(transition: JsValue) -> Result<String, Refusal> {
    let transition: EngineSpaceFounderTransition = from_js(transition)?;
    Ok(engine::verify_space_founder_transition_record(&transition)?)
}

/// A transition's own id — what the next one names as `prev`, and the rkey it is published at.
#[wasm_bindgen(js_name = spaceFounderTransitionId)]
pub fn space_founder_transition_id(transition: JsValue) -> Result<String, Refusal> {
    let transition: EngineSpaceFounderTransition = from_js(transition)?;
    Ok(engine::space_founder_transition_id(&transition)?)
}

/// The founder authority in force: the genesis key until a settled transition moves it.
///
/// ⚡⚡ **The one place this is computed.** Assembling it anywhere else is how a caller authorises a
/// retired key, and the mistake makes no noise — every signature still verifies.
///
/// ⛔⛔ **`identity` is the founder DID's own identity records, the one that continues nothing first.**
/// It is what settles a Space somebody has published a rival transition to — a fingerprint the caller
/// supplies would be a value an attacker could supply just as easily.
///
/// ⛔⛔ **This is the *write* half of the split, so it refuses under anything but `current`.** Naming a
/// key here is naming who may sign the Space's next record, and there is no honest version of that
/// sentence without the account's own proved line. ⓘ Reading a Space does not come through here —
/// `verifySpaceProfile` answers with its standing and keeps answering when this cannot.
#[wasm_bindgen(js_name = spaceFounderKey)]
pub fn space_founder_key(
    genesis: JsValue,
    held: JsValue,
    identity: JsValue,
    floor: JsValue,
) -> Result<Vec<u8>, Refusal> {
    let genesis: EngineSpaceGenesis = from_js(genesis)?;
    let held: Vec<EngineSpaceFounderTransition> = from_js(held)?;
    let identity: Vec<EngineIdentityRecord> = from_js(identity)?;
    let floor: Option<EngineSpaceAuthorityFloor> = from_js(floor)?;
    Ok(engine::space_founder_key(
        &genesis,
        &held,
        &identity,
        floor.as_ref(),
    )?)
}

/// The succession in force, oldest first, with the standing that says whether it is finished.
///
/// ⚡⚡ **`standing` is part of the answer, not a diagnostic.** `incomplete` means the account's
/// identity has moved past this Space: the key in force is one it has retired, so what that key wrote
/// stands and it may write nothing more until the missing transition is published.
#[wasm_bindgen(js_name = spaceFounderChain)]
pub fn space_founder_chain(
    genesis: JsValue,
    held: JsValue,
    identity: JsValue,
    floor: JsValue,
) -> Result<JsValue, Refusal> {
    let genesis: EngineSpaceGenesis = from_js(genesis)?;
    let held: Vec<EngineSpaceFounderTransition> = from_js(held)?;
    let identity: Vec<EngineIdentityRecord> = from_js(identity)?;
    let floor: Option<EngineSpaceAuthorityFloor> = from_js(floor)?;
    to_js(&engine::space_founder_chain(
        &genesis,
        &held,
        &identity,
        floor.as_ref(),
    )?)
}

/// Fold every floor held for one Space — the device's own and the durable one in the repository —
/// into the one in force.
///
/// ⛔⛔ **Forwards only.** The copies go out of step whenever a device was offline for a transition,
/// and the *older* one is the one an attacker would rather the reader used, so there is no
/// newest-wins here and no timestamp to lie about: each floor is placed on the founder line the held
/// records derive, and the furthest along decides.
///
/// ⛔ A floor whose key is on no version of that line throws rather than being dropped — the caller
/// shows the Space as `unavailable` and keeps both copies. Returns `null` when nothing was handed in.
#[wasm_bindgen(js_name = mergeSpaceAuthorityFloors)]
pub fn merge_space_authority_floors(
    genesis: JsValue,
    policies: JsValue,
    succession: JsValue,
    identity: JsValue,
    floors: JsValue,
) -> Result<JsValue, Refusal> {
    let genesis: EngineSpaceGenesis = from_js(genesis)?;
    let policies: Vec<EngineSpacePolicy> = from_js(policies)?;
    let succession: Vec<EngineSpaceFounderTransition> = from_js(succession)?;
    let identity: Vec<EngineIdentityRecord> = from_js(identity)?;
    let floors: Vec<EngineSpaceAuthorityFloor> = from_js(floors)?;
    to_js(&engine::merge_space_authority_floors(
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
/// authorises nobody until `spacePolicyHead` walks onto it, and the walk re-derives that from the
/// whole set rather than remembering a verdict taken when the record was first seen.
#[wasm_bindgen(js_name = verifySpacePolicyRecord)]
pub fn verify_space_policy_record(policy: JsValue) -> Result<String, Refusal> {
    let policy: EngineSpacePolicy = from_js(policy)?;
    Ok(engine::verify_space_policy_record(&policy)?)
}

/// A policy's own id — what its successor names as `prev`.
#[wasm_bindgen(js_name = spacePolicyId)]
pub fn space_policy_id(policy: JsValue) -> Result<String, Refusal> {
    let policy: EngineSpacePolicy = from_js(policy)?;
    Ok(engine::space_policy_id(&policy)?)
}

/// The policy in force, computed from every policy held for the Space.
///
/// ⚡⚡ **A walk over the set, never a memory of arrival order.** A fork — two authorised keys both
/// answering one parent, which both of them were entitled to do — is settled identically by every
/// reader and by a rebuilt index.
///
/// ⛔⛔ **`succession` pins the walk.** Each founder transition names the head it happened at, and that
/// link becomes a waypoint the walk must pass through — otherwise a retired founding key, which was
/// real authority at every node below it, could fork the chain there and name itself a manager on the
/// branch. ⚠ A waypoint that is not held answers `null`, because a shorter chain is exactly what the
/// pin refuses.
///
/// ⚠ **Under a lag the walk is bounded rather than refused.** The head a lagging Space had when it was
/// last placeable is a head somebody signed while they held the Space; answering nothing there would
/// take a Space's managers away because its founder changed a key somewhere else.
#[wasm_bindgen(js_name = spacePolicyHead)]
pub fn space_policy_head(
    genesis: JsValue,
    held: JsValue,
    succession: JsValue,
    identity: JsValue,
    floor: JsValue,
) -> Result<JsValue, Refusal> {
    let genesis: EngineSpaceGenesis = from_js(genesis)?;
    let held: Vec<EngineSpacePolicy> = from_js(held)?;
    let succession: Vec<EngineSpaceFounderTransition> = from_js(succession)?;
    let identity: Vec<EngineIdentityRecord> = from_js(identity)?;
    let floor: Option<EngineSpaceAuthorityFloor> = from_js(floor)?;
    to_js(&engine::space_policy_head(
        &genesis,
        &held,
        &succession,
        &identity,
        floor.as_ref(),
    )?)
}

// The binding is exercised on its real target (wasm) via `wasm-pack test --node`; these tests are
// gated off the native build so the workspace's native `cargo test` stays clean.
#[cfg(all(test, target_arch = "wasm32"))]
mod tests {
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    fn chat_capsule_crosses_the_binding() {
        let bytes = vec![71; 300_000];
        let file = ChatCapsule::new("photo.jpg", "image/jpeg", &bytes).unwrap();
        let opened = open_chat_capsule(
            &file.private_body(),
            &file.blob(),
            "photo.jpg",
            "image/jpeg",
        )
        .unwrap();
        assert_eq!(bytes, opened);
    }
    use wisy_engine::{
        EngineAdmission, EngineChannelIdentity, EngineCreatedGate, EngineDeviceKeyMint,
        EngineMember, EnginePolicy, EngineProvisionParams, EngineResolvedIdentity,
        EngineSpaceManager,
    };

    /// The channel these tests are about: Alice's, at rkey `chan`. ⓘ A channel is the pair, so it
    /// crosses as an object rather than a string (D10).
    fn chan() -> JsValue {
        to_js(&EngineChannelIdentity {
            founded_by: "did:plc:alice".into(),
            channel_id: "chan".into(),
        })
        .unwrap()
    }

    const NOW: f64 = 1_721_800_000_000.0;

    fn identity_seed(seed: u8) -> Vec<u8> {
        (0u8..32).map(|i| i.wrapping_add(seed)).collect()
    }

    /// A member with one freshly minted device key, marshalled the way a JS caller would build it.
    fn member(e: &mut WasmEngine, operator: bool) -> EngineMember {
        let minted = e.mint_device_key("dev".into(), NOW).unwrap();
        let mint: EngineDeviceKeyMint = serde_wasm_bindgen::from_value(minted).unwrap();
        cited(
            e,
            EngineMember {
                did: e.did(),
                is_operator: operator,
                identity_record_id: String::new(),
                identity_seq: 1,
                device_keys: vec![mint.key.clone()],
            },
        )
    }

    /// A member whose cited record id is the one derived from the record they would publish (D64).
    fn cited(e: &WasmEngine, m: EngineMember) -> EngineMember {
        let id = identity_record_id(to_js(&resolved(e, &m).record).unwrap()).unwrap();
        EngineMember {
            identity_record_id: id,
            ..m
        }
    }

    fn params(
        number: u64,
        previous: Option<&EngineBundle>,
        members: Vec<EngineMember>,
    ) -> EngineProvisionParams {
        EngineProvisionParams {
            channel: EngineChannelIdentity {
                founded_by: "did:plc:alice".into(),
                channel_id: "chan".into(),
            },
            epoch_id: format!("chan_epoch_{number}"),
            epoch_number: number,
            previous_epoch_id: previous.map(|p| p.epoch_id.clone()),
            previous_member_set_hash: previous.map(|p| p.member_set_hash.clone()),
            previous_branch_id: previous.map(|p| engine::branch_id(p).unwrap()),
            // ⚠ The predecessor's own version, never this build's ceiling — the floor that stops an
            // emptied exclusion list minting a downgrade every reader refuses.
            previous_protocol_version: previous.map(|p| p.protocol_version),
            created_at: NOW as u64,
            // ⓘ `open`, because these tests are about the marshalling path and not the door — a
            // newcomer under the `invite` default owes an exhibit that has nothing to do with the ABI.
            policy: EnginePolicy {
                join: "open".into(),
                ..engine::default_policy()
            },
            members,
            admissions: vec![],
            renewals: vec![],
        }
    }

    /// ⚡⚡ A Space, through the binding: the founder's copy and a copy that has been through a wire
    /// encoding derive **one** id, and a single moved byte is refused rather than renamed.
    #[wasm_bindgen_test]
    fn a_space_is_founded_and_replicated_through_the_binding() {
        let founder =
            WasmEngine::from_identity_seed("did:plc:founder".into(), &identity_seed(1)).unwrap();
        let manager =
            WasmEngine::from_identity_seed("did:plc:manager".into(), &identity_seed(2)).unwrap();

        let genesis = founder
            .found_space("2026-08-13T00:00:00.000Z".into())
            .unwrap();
        let space_id = verify_space_genesis(genesis.clone()).unwrap();
        assert_eq!(space_id.len(), 52);

        // The copy a participant stores: the same value, after a serde round trip.
        let replica: EngineSpaceGenesis = from_js(genesis.clone()).unwrap();
        assert_eq!(
            verify_space_genesis(to_js(&replica).unwrap()).unwrap(),
            space_id
        );

        let mut tampered = replica.clone();
        tampered.created_at = "2026-08-13T00:00:00.001Z".into();
        assert!(verify_space_genesis(to_js(&tampered).unwrap()).is_err());

        // A stranger cannot speak for the Space until the founder's policy names their key.
        let draft = |space_id: &str, seq: u64| EngineSpaceProfileDraft {
            space_id: space_id.into(),
            seq,
            updated_at: "2026-08-13T00:00:01.000Z".into(),
            name: "Kamebara".into(),
            description: None,
            logo: None,
            about: None,
            cover: None,
            accent: None,
            tags: Vec::new(),
            language: None,
            listed: true,
            filing: None,
        };
        // ⓘ No founder transition has been signed for this Space, so every call below hands in an
        // empty succession — the ordinary case, which says *the genesis key still holds it*.
        let unmoved = || JsValue::from(js_sys::Array::new());
        let unread = || JsValue::from(js_sys::Array::new());
        // ⛔⛔ The founder's identity line — one record, because this account has never rotated — and
        // every current-authority read needs it. A Space holding no transition under an account that
        // *has* moved on is exactly a genesis key the identity retired, and nothing but the line
        // tells the two apart ⇒ no line is `unknown`, and unknown is unavailability.
        let founder_line = || {
            let out = js_sys::Array::new();
            out.push(
                &founder
                    .sign_identity_record(
                        "2026-08-13T00:00:00.000Z".into(),
                        None,
                        to_js(&EngineDeviceList {
                            identity_seq: 1,
                            keys: Vec::new(),
                            key_version: None,
                        })
                        .unwrap(),
                    )
                    .unwrap(),
            );
            JsValue::from(out)
        };

        let mine = founder
            .sign_space_profile(to_js(&draft(&space_id, 1)).unwrap())
            .unwrap();
        assert_eq!(
            verify_space_profile(
                mine.clone(),
                genesis.clone(),
                JsValue::NULL,
                unmoved(),
                founder_line(),
                JsValue::NULL,
            )
            .unwrap(),
            "current",
        );
        // ⛔⛔ A caller that has not read the founder's identity has not read the Space — but *not
        // reading* is not the same as *being told no*. The record stands on its own signature and the
        // word says the account was never asked, which is what keeps a Space alive through an
        // identity server that is simply down.
        assert_eq!(
            verify_space_profile(
                mine.clone(),
                genesis.clone(),
                JsValue::NULL,
                unmoved(),
                unread(),
                JsValue::NULL,
            )
            .unwrap(),
            "unknown",
        );

        let theirs = manager
            .sign_space_profile(to_js(&draft(&space_id, 2)).unwrap())
            .unwrap();
        assert!(verify_space_profile(
            theirs.clone(),
            genesis.clone(),
            JsValue::NULL,
            unmoved(),
            founder_line(),
            JsValue::NULL,
        )
        .is_err());

        let policy = founder
            .sign_space_policy(
                to_js(&EngineSpacePolicyDraft {
                    space_id: space_id.clone(),
                    prev: None,
                    updated_at: "2026-08-13T00:00:03.000Z".into(),
                    managers: vec![EngineSpaceManager {
                        did: "did:plc:manager".into(),
                        signing_public: manager.signing_public(),
                    }],
                })
                .unwrap(),
            )
            .unwrap();
        let only = |x: &JsValue| {
            let out = js_sys::Array::new();
            out.push(x);
            JsValue::from(out)
        };
        verify_space_policy(
            policy.clone(),
            genesis.clone(),
            only(&policy),
            unmoved(),
            founder_line(),
            JsValue::NULL,
        )
        .unwrap();
        verify_space_profile(
            theirs.clone(),
            genesis.clone(),
            policy.clone(),
            unmoved(),
            founder_line(),
            JsValue::NULL,
        )
        .unwrap();

        // ⚡⚡ Two authorised keys answering one parent is a fork, and both were entitled to write it.
        // What must never depend on anything is which one a reader lands on.
        let parent = space_policy_id(policy.clone()).unwrap();
        let child = |engine: &WasmEngine, at: &str| {
            engine
                .sign_space_policy(
                    to_js(&EngineSpacePolicyDraft {
                        space_id: space_id.clone(),
                        prev: Some(parent.clone()),
                        updated_at: at.into(),
                        managers: vec![],
                    })
                    .unwrap(),
                )
                .unwrap()
        };
        let a = child(&founder, "2026-08-13T01:00:00.000Z");
        let b = child(&manager, "2026-08-13T01:00:01.000Z");
        let held = |x: &JsValue, y: &JsValue, z: &JsValue| {
            let out = js_sys::Array::new();
            out.push(x);
            out.push(y);
            out.push(z);
            JsValue::from(out)
        };
        let one: EngineSpacePolicy = from_js(
            space_policy_head(
                genesis.clone(),
                held(&policy, &a, &b),
                unmoved(),
                founder_line(),
                JsValue::NULL,
            )
            .unwrap(),
        )
        .unwrap();
        let other: EngineSpacePolicy = from_js(
            space_policy_head(
                genesis.clone(),
                held(&b, &a, &policy),
                unmoved(),
                founder_line(),
                JsValue::NULL,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(one, other, "a fork must not be settled by arrival order");

        // ⛔⛔ And the founder moves the Space onto a successor key. The retired key stops being
        // authority; a display revision at or past the pin needs the successor, one below it does not.
        // ⓘ The successor is the *same account* on a new key, and the two identity records are what
        // proves it. There is no field to type a key into.
        let successor =
            WasmEngine::from_identity_seed("did:plc:founder".into(), &identity_seed(3)).unwrap();
        let rotated_at = "2026-08-21T00:00:00.000Z";
        let no_devices = to_js(&EngineDeviceList {
            identity_seq: 1,
            keys: vec![],
            key_version: None,
        })
        .unwrap();
        let previous = founder
            .sign_identity_record("2026-08-20T00:00:00.000Z".into(), None, no_devices.clone())
            .unwrap();
        let next_devices = to_js(&EngineDeviceList {
            identity_seq: 2,
            keys: vec![],
            key_version: None,
        })
        .unwrap();
        let next = successor
            .sign_rotated_identity_record(
                rotated_at.into(),
                None,
                rotated_at.into(),
                founder
                    .attest_successor(
                        from_js::<wisy_engine::EngineFingerprints>(
                            successor.fingerprints().unwrap(),
                        )
                        .unwrap()
                        .identity,
                        rotated_at.into(),
                    )
                    .unwrap(),
                next_devices,
            )
            .unwrap();
        let moved = founder
            .sign_space_founder_transition(
                to_js(&EngineSpaceFounderTransitionDraft {
                    space_id: space_id.clone(),
                    prev: None,
                    at_policy: Some(space_policy_id(policy.clone()).unwrap()),
                    at_profile: Some(space_profile_ref(theirs.clone()).unwrap()),
                    from_profile_seq: 3,
                    rotated_at: rotated_at.into(),
                    previous: from_js(previous.clone()).unwrap(),
                    next: from_js(next.clone()).unwrap(),
                })
                .unwrap(),
            )
            .unwrap();
        // ⛔⛔ Half a record until the key it hands authority to has accepted this exact position.
        // Everything the retired key could vary and grind — the pinned policy link, the pinned
        // revision, the seq floor, the stamp — is inside what the successor signs here.
        assert!(
            verify_space_founder_transition_record(moved.clone()).is_err(),
            "a position the successor has not accepted is not a transition",
        );
        let moved = successor
            .accept_space_founder_transition(moved.clone())
            .unwrap();
        verify_space_founder_transition_record(moved.clone()).unwrap();
        let succession = || {
            let out = js_sys::Array::new();
            out.push(&moved);
            JsValue::from(out)
        };
        // ⛔⛔ The account's own identity line, which is what settles a Space somebody has published a
        // rival transition to — and the only thing that can, since both rivals would be signed by the
        // same key and that key can grind ids at will.
        let line = || {
            let out = js_sys::Array::new();
            out.push(&previous);
            out.push(&next);
            JsValue::from(out)
        };
        verify_space_founder_transition(
            moved.clone(),
            genesis.clone(),
            JsValue::NULL,
            JsValue::from(js_sys::Array::new()),
            line(),
        )
        .unwrap();
        assert_eq!(
            space_founder_key(genesis.clone(), succession(), line(), JsValue::NULL).unwrap(),
            successor.signing_public(),
        );
        // ⛔ And without the line there is no answer at all — never the retired key, quietly. ⓘ This
        // is the *write* half: naming a key here is naming who may sign next, and that is a claim
        // about the account. Reading the Space keeps working, which is the whole of the split.
        assert!(space_founder_key(genesis.clone(), succession(), unread(), JsValue::NULL).is_err());
        // Below the pin the old revision still stands…
        verify_space_profile(
            mine.clone(),
            genesis.clone(),
            policy.clone(),
            succession(),
            line(),
            JsValue::NULL,
        )
        .unwrap();
        // …and at it, the retired key writes nothing while the successor does.
        let stale = founder
            .sign_space_profile(to_js(&draft(&space_id, 3)).unwrap())
            .unwrap();
        assert!(verify_space_profile(
            stale,
            genesis.clone(),
            policy.clone(),
            succession(),
            line(),
            JsValue::NULL,
        )
        .is_err());
        let fresh = successor
            .sign_space_profile(to_js(&draft(&space_id, 3)).unwrap())
            .unwrap();
        verify_space_profile(
            fresh,
            genesis.clone(),
            policy.clone(),
            succession(),
            line(),
            JsValue::NULL,
        )
        .unwrap();

        // ⛔⛔ And the standing is enforced where it is *known*: hand in the line without the
        // transition and a revision nothing dates is refused rather than admitted under the key the
        // account has retired.
        let seized = founder
            .sign_space_profile(to_js(&draft(&space_id, 9)).unwrap())
            .unwrap();
        assert!(
            verify_space_profile(
                seized,
                genesis.clone(),
                policy.clone(),
                unmoved(),
                line(),
                JsValue::NULL,
            )
            .is_err(),
            "the account moved and this Space did not follow, so a new revision is nobody's",
        );
        // …while the revision the succession dates to before the pin is readable all the same, under
        // a word that says which of the two answers it is.
        assert_eq!(
            verify_space_profile(
                mine.clone(),
                genesis.clone(),
                policy.clone(),
                succession(),
                line(),
                JsValue::NULL,
            )
            .unwrap(),
            "current",
        );

        // ⛔⛔ A repository that stops serving a transition it once served has un-settled a succession,
        // and the reader drops back onto the key that transition retired — with every signature still
        // verifying. ⇒ what this reader proved is sealed to it and honoured monotonically.
        let floor = successor
            .seal_space_authority(
                genesis.clone(),
                JsValue::from(js_sys::Array::new()),
                JsValue::from(js_sys::Array::new()),
                succession(),
                line(),
            )
            .unwrap();
        let floor = || successor.open_space_authority(floor.clone()).unwrap();
        let stale_line = || {
            let out = js_sys::Array::new();
            out.push(&previous);
            JsValue::from(out)
        };
        let regained = founder
            .sign_space_profile(to_js(&draft(&space_id, 9)).unwrap())
            .unwrap();
        assert_eq!(
            verify_space_profile(
                regained.clone(),
                genesis.clone(),
                policy.clone(),
                unmoved(),
                stale_line(),
                JsValue::NULL,
            )
            .unwrap(),
            "current",
            "withholding both the transition and half the line puts the retired key back in force",
        );
        assert!(
            verify_space_profile(
                regained,
                genesis.clone(),
                policy.clone(),
                unmoved(),
                stale_line(),
                floor(),
            )
            .is_err(),
            "…and the floor is what refuses to go back",
        );
        assert!(
            successor
                .seal_space_authority(
                    genesis.clone(),
                    JsValue::from(js_sys::Array::new()),
                    JsValue::from(js_sys::Array::new()),
                    unmoved(),
                    line(),
                )
                .is_err(),
            "a floor is only ever written from a reading that stands current",
        );

        // The same for two rival display revisions.
        let pair = |x: &JsValue, y: &JsValue| {
            let out = js_sys::Array::new();
            out.push(x);
            out.push(y);
            JsValue::from(out)
        };
        let current: EngineSpaceProfile =
            from_js(space_profile_current(pair(&mine, &theirs)).unwrap()).unwrap();
        let reversed: EngineSpaceProfile =
            from_js(space_profile_current(pair(&theirs, &mine)).unwrap()).unwrap();
        assert_eq!(current, reversed);
    }

    // Exercises the full marshalling path AND getrandom-in-wasm (provision generates keys): build the
    // provision params as JS, provision, seal a message, round-trip it back through JS, and open it.
    #[wasm_bindgen_test]
    fn provision_and_message_through_the_binding() {
        let mut alice =
            WasmEngine::from_identity_seed("did:plc:alice".into(), &identity_seed(1)).unwrap();

        let alone = vec![member(&mut alice, true)];
        alice
            .provision_epoch(serde_wasm_bindgen::to_value(&params(1, None, alone)).unwrap())
            .unwrap();
        assert!(alice.holds_epoch(chan(), "chan_epoch_1".into()).unwrap());

        // ⚡ A minted epoch is not yet a sendable one, and it crosses as a named refusal: a message is
        // sealed on the branch id of the record the epoch was accepted at, and that name is a hash of
        // a signed record which does not exist until the bundle is signed and read back (D57). The
        // round trip is in the test below, where an engine has accepted something.
        assert!(alice
            .seal_message(chan(), "a-key-id".into(), b"through wasm",)
            .is_err());
    }

    /// This member's identity record as a reader would have fetched it — the record itself crosses,
    /// and the engine derives the signing key, sequence and live keys from what verifies.
    fn resolved(e: &WasmEngine, m: &EngineMember) -> EngineResolvedIdentity {
        let record = e
            .sign_identity_record(
                "2026-07-25T00:00:00.000Z".into(),
                None,
                to_js(&EngineDeviceList {
                    identity_seq: m.identity_seq,
                    keys: m.device_keys.clone(),
                    key_version: None,
                })
                .unwrap(),
            )
            .unwrap();
        EngineResolvedIdentity {
            record: serde_wasm_bindgen::from_value(record).unwrap(),
            chain: Vec::new(),
            renewals: Vec::new(),
        }
    }

    fn accept_params(
        bundle: &EngineBundle,
        resolved: Vec<EngineResolvedIdentity>,
    ) -> EngineAcceptParams {
        EngineAcceptParams {
            next: bundle.clone(),
            founded_by: "did:plc:alice".into(),
            resolved,
        }
    }

    // The device half of the crossing, through the binding a browser actually calls: propose here,
    // endorse there, and open a session on this machine that holds **no identity seed**.
    #[wasm_bindgen_test]
    fn a_second_device_is_enrolled_through_the_binding() {
        // ⚡ Three calls on two sides, and the shape of the problem is in the signatures: the proposing
        // half is a free function because the machine calling it has no engine to be a method of.
        let seed = identity_seed(7);
        let laptop = WasmEngine::from_identity_seed("did:plc:alice".into(), &seed).unwrap();

        // ⓘ An account has to publish a keyring before it can take anybody in: version 0 is the
        // identity scalar, and there is no such thing as addressing that to a device.
        let first_ring: EngineKeyring = serde_wasm_bindgen::from_value(
            laptop
                .address_account_key(
                    JsValue::UNDEFINED,
                    to_js(&Vec::<EngineDeviceKey>::new()).unwrap(),
                    to_js(&Vec::<EngineDeviceRenewal>::new()).unwrap(),
                    NOW,
                )
                .unwrap(),
        )
        .unwrap();
        let listing = |seq: u64, keys: Vec<EngineDeviceKey>, version: u32| {
            to_js(&EngineDeviceList {
                identity_seq: seq,
                keys,
                key_version: Some(version),
            })
            .unwrap()
        };
        let record = laptop
            .sign_identity_record(
                "2026-08-21T00:00:00.000Z".into(),
                None,
                listing(1, vec![], first_ring.version),
            )
            .unwrap();

        let proposal: wisy_engine::EngineEnrollmentProposal = serde_wasm_bindgen::from_value(
            begin_device_enrollment("did:plc:alice".into(), "phone".into(), NOW).unwrap(),
        )
        .unwrap();
        let enrollment: wisy_engine::EngineEnrollment = serde_wasm_bindgen::from_value(
            laptop
                .endorse_device_enrollment(
                    to_js(&first_ring).unwrap(),
                    to_js(&proposal.claim).unwrap(),
                    record.clone(),
                    NOW,
                )
                .unwrap(),
        )
        .unwrap();

        // The host's step: the endorsed package is merged into the account's list and published, and
        // the keyring is re-addressed to include it.
        let keyring: EngineKeyring = serde_wasm_bindgen::from_value(
            laptop
                .address_account_key(
                    to_js(&first_ring).unwrap(),
                    to_js(&vec![enrollment.key.clone()]).unwrap(),
                    to_js(&Vec::<EngineDeviceRenewal>::new()).unwrap(),
                    NOW,
                )
                .unwrap(),
        )
        .unwrap();
        let after = laptop
            .sign_identity_record(
                "2026-08-21T00:00:00.000Z".into(),
                None,
                listing(2, vec![enrollment.key.clone()], keyring.version),
            )
            .unwrap();

        // ⛔⛔ **What crossed is one wrap of a scoped key, and nothing else.** No identity seed, no
        // identity scalar, no vault seed — so this session is a device of the account rather than a
        // second copy of it, and a revoke takes it back.
        let mut phone = WasmEngine::from_device_enrollment(
            &proposal.seed,
            to_js(&proposal.claim).unwrap(),
            to_js(&enrollment.grant).unwrap(),
            after.clone(),
            NOW,
        )
        .unwrap();

        assert!(!phone.is_account());
        assert_eq!(phone.acting_key_id(), Some(enrollment.key.key_id.clone()));
        assert_eq!(
            phone.signing_public(),
            laptop.signing_public(),
            "in public both machines are the same account, because nothing rotated"
        );
        assert_ne!(
            phone.acting_signing_public(),
            phone.signing_public(),
            "and what it signs with is its own key, which the account's record names"
        );
        assert!(phone.holds_device_key(enrollment.key.key_id.clone()));

        // ⚡ A reload is the same two stored values plus the two published documents.
        let again = WasmEngine::from_device_key(
            after.clone(),
            to_js(&Vec::<EngineDeviceRenewal>::new()).unwrap(),
            enrollment.key.key_id.clone(),
            &proposal.seed,
            to_js(&keyring).unwrap(),
            NOW,
        )
        .unwrap();
        assert_eq!(again.account_key_version(), keyring.version);

        // ⚡ And the refusal crosses as a thrown error rather than as a value: a grant whose package
        // was never published installs nothing.
        assert!(complete_device_enrollment(
            &proposal.seed,
            to_js(&proposal.claim).unwrap(),
            to_js(&enrollment.grant).unwrap(),
            record,
            NOW,
        )
        .is_err());

        // ⛔⛔ **And an unresolved device crosses as a *field*, not as a thrown string.** Two genuine
        // successions of one key leave that device with no resolved key at all, so a list built from
        // `keys` alone would show a blank row — indistinguishable from expired, withdrawn or offline,
        // and the only one of the four a person cannot act on without being told what it is. ⇒ the
        // host reads `contested`, and never has to match on an error message to draw the row.
        let due = NOW + 21.0 * 24.0 * 60.0 * 60.0 * 1000.0;
        let renew = |on: &mut WasmEngine, at: f64| -> wisy_engine::EngineDeviceRenewalMint {
            serde_wasm_bindgen::from_value(
                on.renew_device_key(
                    after.clone(),
                    to_js(&Vec::<EngineDeviceRenewal>::new()).unwrap(),
                    at,
                )
                .unwrap(),
            )
            .unwrap()
        };
        let one = renew(&mut phone, due);
        let two = renew(&mut phone, due + 1.0);
        let rivals = vec![one.renewal.clone(), two.renewal.clone()];

        let seen: wisy_engine::EngineResolvedDevices = serde_wasm_bindgen::from_value(
            resolve_device_keys(after.clone(), to_js(&rivals).unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(seen.contested.len(), 1);
        assert_eq!(seen.contested[0].predecessor_key_id, enrollment.key.key_id);
        assert_eq!(seen.contested[0].successor_key_ids.len(), 2);
        assert!(!seen.keys.iter().any(|k| k.key_id == one.key_id));

        // ⓘ And opening under either rival refuses rather than quietly acting under a key half the
        // network would resolve differently.
        assert!(WasmEngine::from_device_key(
            after,
            to_js(&rivals).unwrap(),
            one.key_id.clone(),
            &one.seed,
            to_js(&keyring).unwrap(),
            due + 2.0,
        )
        .is_err());
    }

    #[wasm_bindgen_test]
    fn a_device_key_loaded_from_its_seed_opens_the_wrap_through_the_binding() {
        let mut alice =
            WasmEngine::from_identity_seed("did:plc:alice".into(), &identity_seed(7)).unwrap();
        let mut bob =
            WasmEngine::from_identity_seed("did:plc:bob".into(), &identity_seed(8)).unwrap();
        let minted = bob.mint_device_key("phone".into(), NOW).unwrap();
        let mint: EngineDeviceKeyMint = serde_wasm_bindgen::from_value(minted).unwrap();

        let alice_member = member(&mut alice, true);
        let bob_member = EngineMember {
            did: bob.did(),
            is_operator: false,
            identity_record_id: String::new(),
            identity_seq: 1,
            device_keys: vec![mint.key.clone()],
        };
        let bob_member = cited(&bob, bob_member);
        let readings = vec![resolved(&alice, &alice_member), resolved(&bob, &bob_member)];
        let bundle = alice
            .provision_epoch(
                serde_wasm_bindgen::to_value(&params(1, None, vec![alice_member, bob_member]))
                    .unwrap(),
            )
            .unwrap();
        let bundle: EngineBundle = serde_wasm_bindgen::from_value(bundle).unwrap();

        let mut next =
            WasmEngine::from_identity_seed("did:plc:bob".into(), &identity_seed(8)).unwrap();
        // ⓘ The answer is the channels where this key was addressed and could not open — empty here,
        // and a host that drops it is one where a minter's faulty wrap reads as an ordinary absence.
        let faults: Vec<wisy_engine::EngineRecoveryFault> = serde_wasm_bindgen::from_value(
            next.load_device_key(mint.key.key_id.clone(), mint.seed.clone())
                .unwrap(),
        )
        .unwrap();
        assert!(faults.is_empty());
        let accepted: wisy_engine::EngineAcceptedEpoch = serde_wasm_bindgen::from_value(
            next.accept_epoch(
                serde_wasm_bindgen::to_value(&accept_params(&bundle, readings)).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(accepted.held);
        assert!(next.holds_epoch(chan(), "chan_epoch_1".into()).unwrap());

        // ⚡ The message round trip, and it lives here because an engine can only send on a branch it
        // accepted: the full marshalling path, getrandom-in-wasm, and the ratchet.
        let msg = next
            .seal_message(chan(), mint.key.key_id.clone(), b"through wasm")
            .unwrap();
        let sealed: wisy_engine::EngineSealedMessage =
            serde_wasm_bindgen::from_value(msg.clone()).unwrap();
        assert_eq!(sealed.pos, 0, "the engine owns the counter, and starts it");
        assert_eq!(
            sealed.sender_key_id, mint.key.key_id,
            "the coordinate is the published key id"
        );
        assert_eq!(
            sealed.signature.len(),
            64,
            "the sending device signs every message it writes"
        );
        assert_eq!(next.open_message(chan(), msg).unwrap(), b"through wasm");

        // ⓘ And the branch that message went out on is one the host can now name. The route is the
        // pair of tags a browser files and finds a conversation under; before it, a host could open a
        // message it had no way of having asked an index for.
        let routes: Vec<wisy_engine::EngineBranchRoute> =
            serde_wasm_bindgen::from_value(next.readable_branch_routes(chan()).unwrap()).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].branch_id, engine::branch_id(&bundle).unwrap());
        assert_eq!(routes[0].branch_tag, sealed.branch_tag);
        assert_ne!(routes[0].channel_tag, routes[0].branch_tag);

        // ⚡ A quotation across the boundary, through the marshalling. The interesting half — that a
        // newcomer cannot open it — needs a third member and lives in the Rust suite; what crosses
        // here is that the shape survives JS, and that a torn one is refused rather than opened.
        let quoted = next
            .seal_quote(
                chan(),
                mint.key.key_id.clone(),
                to_js(&sealed).unwrap(),
                b"the old line",
            )
            .unwrap();
        assert_eq!(
            next.open_quote(chan(), quoted.clone()).unwrap(),
            b"the old line"
        );
        let mut torn: wisy_engine::EngineSealedQuote =
            serde_wasm_bindgen::from_value(quoted).unwrap();
        *torn.ciphertext.last_mut().unwrap() ^= 1;
        assert!(next.open_quote(chan(), to_js(&torn).unwrap()).is_err());

        // ⚡ Authentication before anything is remembered, across the wasm boundary: a tampered
        // ciphertext is refused and the real message behind it still opens.
        let good = next
            .seal_message(chan(), mint.key.key_id.clone(), b"and again")
            .unwrap();
        let mut tampered: wisy_engine::EngineSealedMessage =
            serde_wasm_bindgen::from_value(good.clone()).unwrap();
        *tampered.ciphertext.last_mut().unwrap() ^= 1;
        assert!(next
            .open_message(chan(), to_js(&tampered).unwrap())
            .is_err());

        // ⛔ And who wrote it is checked rather than inferred: every member holds the epoch root, so
        // without the device signature a member sealing at another's coordinate is credited to them.
        let mut impostor: wisy_engine::EngineSealedMessage =
            serde_wasm_bindgen::from_value(good.clone()).unwrap();
        impostor.signature[0] ^= 1;
        assert!(next
            .open_message(chan(), to_js(&impostor).unwrap())
            .is_err());

        assert_eq!(next.open_message(chan(), good).unwrap(), b"and again");

        // And the acceptance state crosses a restart through the sealed checkpoint: a fresh engine
        // from the same scalar resumes at the head this one accepted.
        let sealed = next.export_channel_checkpoint(chan()).unwrap();
        let mut restarted =
            WasmEngine::from_identity_seed("did:plc:bob".into(), &identity_seed(8)).unwrap();
        let head: wisy_engine::EngineChannelHead =
            serde_wasm_bindgen::from_value(restarted.import_channel_checkpoint(sealed).unwrap())
                .unwrap();
        assert_eq!(head.epoch_number, 1);
        assert_eq!(head.branch_id, engine::branch_id(&bundle).unwrap());
    }

    // ⚡⚡ The identity a chain established, through the browser boundary. A record proves things about
    // its own author and nothing about who that author is, so a server that can write into Alice's
    // repository publishes a whole new identity under her DID and mints in her name — every
    // one-record check passes. What refuses it is the engine remembering what it accepted, and that
    // memory has to survive the marshalling: `firstContact` and the continuity chain are both new
    // fields, and a field that does not cross turns this refusal back into an acceptance.
    #[wasm_bindgen_test]
    fn a_second_identity_under_a_did_the_chain_anchored_is_refused_through_the_binding() {
        let mut alice =
            WasmEngine::from_identity_seed("did:plc:alice".into(), &identity_seed(21)).unwrap();
        let mut bob =
            WasmEngine::from_identity_seed("did:plc:bob".into(), &identity_seed(22)).unwrap();
        let (am, bm) = (member(&mut alice, true), member(&mut bob, false));
        let readings = vec![resolved(&alice, &am), resolved(&bob, &bm)];
        let first: EngineBundle = serde_wasm_bindgen::from_value(
            alice
                .provision_epoch(
                    serde_wasm_bindgen::to_value(&params(1, None, vec![am, bm.clone()])).unwrap(),
                )
                .unwrap(),
        )
        .unwrap();

        let accepted: wisy_engine::EngineAcceptedEpoch = serde_wasm_bindgen::from_value(
            bob.accept_epoch(
                serde_wasm_bindgen::to_value(&accept_params(&first, readings.clone())).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        // ⚠ First contact is anchored, not verified, and the caller is told which members it was.
        assert_eq!(accepted.first_contact, vec!["did:plc:alice", "did:plc:bob"]);

        let mut forger =
            WasmEngine::from_identity_seed("did:plc:alice".into(), &identity_seed(23)).unwrap();
        let base = member(&mut forger, true);
        let forged = cited(
            &forger,
            EngineMember {
                identity_seq: 2,
                ..base
            },
        );
        let forged_reading = resolved(&forger, &forged);
        let second: EngineBundle = serde_wasm_bindgen::from_value(
            forger
                .provision_epoch(
                    serde_wasm_bindgen::to_value(&params(
                        2,
                        Some(&first),
                        vec![forged, bm.clone()],
                    ))
                    .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        let refused = bob.accept_epoch(
            serde_wasm_bindgen::to_value(&accept_params(
                &second,
                vec![forged_reading.clone(), readings[1].clone()],
            ))
            .unwrap(),
        );
        assert!(refused.is_err());

        // ⚡⚡ And the same forgery in a channel of the attacker's own, which is the way past an anchor
        // that is kept per channel: a browser tab holds one engine and walks every channel through it,
        // so *first contact* has to mean the first time this engine met that DID anywhere.
        let mut mallory =
            WasmEngine::from_identity_seed("did:plc:mallory".into(), &identity_seed(24)).unwrap();
        let mm = member(&mut mallory, true);
        let base = member(&mut forger, true);
        let forged = cited(
            &forger,
            EngineMember {
                identity_seq: 2,
                ..base
            },
        );
        let hers: EngineBundle = serde_wasm_bindgen::from_value(
            mallory
                .provision_epoch(
                    serde_wasm_bindgen::to_value(&EngineProvisionParams {
                        channel: EngineChannelIdentity {
                            founded_by: "did:plc:mallory".into(),
                            channel_id: "hers".into(),
                        },
                        ..params(1, None, vec![mm.clone(), forged, bm])
                    })
                    .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        let refused = bob.accept_epoch(
            serde_wasm_bindgen::to_value(&EngineAcceptParams {
                founded_by: "did:plc:mallory".into(),
                resolved: vec![resolved(&mallory, &mm), forged_reading, readings[1].clone()],
                ..accept_params(&hers, Vec::new())
            })
            .unwrap(),
        );
        assert!(refused.is_err());
    }

    // A bundle survives the crossing into JS intact and verifies; a member set edited on the JS side
    // does not. The edit is the one that matters — the member set decides who may mint the next
    // epoch, and the signature covers only its hash.
    #[wasm_bindgen_test]
    fn epoch_bundle_verifies_and_a_swapped_member_set_does_not() {
        let mut alice =
            WasmEngine::from_identity_seed("did:plc:alice".into(), &identity_seed(3)).unwrap();
        let alone = vec![member(&mut alice, true)];
        let bundle = alice
            .provision_epoch(serde_wasm_bindgen::to_value(&params(1, None, alone)).unwrap())
            .unwrap();
        verify_epoch_bundle(bundle.clone()).unwrap();

        let mut edited: EngineBundle = serde_wasm_bindgen::from_value(bundle).unwrap();
        edited.member_set[0].did = "did:plc:mallory".into();
        assert!(verify_epoch_bundle(serde_wasm_bindgen::to_value(&edited).unwrap()).is_err());
    }

    // The acceptance rule through the marshalling: a real two-epoch chain is accepted and the delta
    // comes back as JS with the newcomer named, and a member who wrote themselves in as an operator
    // on the JS side is refused. The second is the whole reason this crossing is tested — the delta
    // is the value a client acts on, and `added` arriving empty would look like an ordinary quiet
    // epoch rather than a failure.
    #[wasm_bindgen_test]
    fn the_transition_rule_crosses_into_js_and_still_refuses_a_self_promotion() {
        let mut alice =
            WasmEngine::from_identity_seed("did:plc:alice".into(), &identity_seed(5)).unwrap();
        let mut bob =
            WasmEngine::from_identity_seed("did:plc:bob".into(), &identity_seed(6)).unwrap();

        let at = |number: u64, previous: Option<&EngineBundle>, members: Vec<EngineMember>| {
            serde_wasm_bindgen::to_value(&params(number, previous, members)).unwrap()
        };

        let alone = vec![member(&mut alice, true)];
        let both = vec![member(&mut alice, true), member(&mut bob, false)];
        let promoted = vec![member(&mut alice, true), member(&mut bob, true)];

        let first = alice.provision_epoch(at(1, None, alone)).unwrap();
        let head: EngineBundle = serde_wasm_bindgen::from_value(first.clone()).unwrap();
        let second = alice.provision_epoch(at(2, Some(&head), both)).unwrap();

        verify_epoch_genesis(first.clone(), "did:plc:alice".into()).unwrap();
        let delta: wisy_engine::EngineTransitionDelta = serde_wasm_bindgen::from_value(
            inspect_epoch_transition(first.clone(), second, "did:plc:alice".into()).unwrap(),
        )
        .unwrap();
        assert_eq!(delta.added, vec!["did:plc:bob".to_string()]);
        assert!(delta.removed.is_empty());

        // Bob is a member and may mint the next height; he signs it himself, so it is intact and
        // verifies. What refuses it is that he arrived at that height as an operator.
        let bobs = bob.provision_epoch(at(2, Some(&head), promoted)).unwrap();
        verify_epoch_bundle(bobs.clone()).unwrap();
        assert!(inspect_epoch_transition(first, bobs, "did:plc:alice".into()).is_err());
    }

    // ⚡ The catalog crossing to JS unchanged. What this adds over the Rust test is exactly that — the
    // bytes are the same core's, so what could differ is the marshalling, and a catalog that arrives
    // reordered or with a truncated field would be a spec a JS caller cannot be held to.
    #[wasm_bindgen_test]
    fn the_conformance_catalog_crosses_to_js_unchanged() {
        let want: Vec<wisy_engine::CatalogEntry> =
            serde_json::from_str(include_str!("../../../tests/kat/catalog.json")).unwrap();
        let got: Vec<wisy_engine::CatalogEntry> =
            serde_wasm_bindgen::from_value(conformance_catalog().unwrap()).unwrap();
        assert_eq!(got, want);
    }

    // ⚠⚠ **A browser with no `crypto` on the global is a real deployment**, not a hypothetical: an
    // insecure origin, a sandboxed iframe, an embedded webview. Drawing an account there used to end
    // in `expect("OS randomness is available")` — a panic across the wasm boundary, which a JS caller
    // cannot report and cannot recover from. ⇒ it is a thrown Error with a fixed, secret-free message.
    #[wasm_bindgen_test]
    fn a_platform_with_no_randomness_throws_rather_than_trapping() {
        wisy_crypto::random::fault::fail_after(0);
        let refused = create_dna("did:plc:alice".into());
        wisy_crypto::random::fault::restore();
        let err: JsValue = refused.unwrap_err().into();
        assert_eq!(
            js_sys::Error::from(err).message(),
            "operating-system randomness is unavailable"
        );
        // The positive control: the very next draw succeeds, so the refusal was the platform and not
        // a state this binding got into.
        assert!(create_dna("did:plc:alice".into()).is_ok());
    }

    // The DNA code is the only form either seed is meant to exist in outside the engine, so the
    // crossing is part of the claim: a code written here restores the same account, and an old one
    // comes back as a version rather than as damage.
    #[wasm_bindgen_test]
    fn a_dna_code_crosses_to_js_and_an_old_one_is_refused_by_number() {
        let dna = create_dna("did:plc:alice".into()).unwrap();
        let parsed: wisy_engine::EngineDna = serde_wasm_bindgen::from_value(dna.clone()).unwrap();
        assert_eq!(parsed.identity_seed.len(), 32);
        assert_ne!(parsed.identity_seed, parsed.vault_seed);

        let code = encode_dna(dna).unwrap();
        assert!(code.starts_with("WISY-KEY-2."));
        let restored: wisy_engine::EngineDna =
            serde_wasm_bindgen::from_value(decode_dna(code).unwrap()).unwrap();
        assert_eq!(restored.identity_seed, parsed.identity_seed);

        let original =
            WasmEngine::from_identity_seed(parsed.did.clone(), &parsed.identity_seed).unwrap();
        let elsewhere =
            WasmEngine::from_identity_seed(restored.did.clone(), &restored.identity_seed).unwrap();
        assert_eq!(original.signing_public(), elsewhere.signing_public());

        // ⚠⚠ A person shown "damaged" for a valid older backup would go looking for a typo.
        assert!(decode_dna("WISY-KEY-1.eyJkaWQiOiJ4In0".into()).is_err());
        assert!(decode_dna("nonsense".into()).is_err());
    }

    // The identity record round-trips through JS and verifies.
    #[wasm_bindgen_test]
    fn identity_record_signs_and_verifies_through_the_binding() {
        let mut alice =
            WasmEngine::from_identity_seed("did:plc:alice".into(), &identity_seed(2)).unwrap();
        // A minted device key crosses into JS and comes back inside the record that lists it.
        let minted = alice
            .mint_device_key("phone".into(), 1_721_800_000_000.0)
            .unwrap();
        let mint: wisy_engine::EngineDeviceKeyMint =
            serde_wasm_bindgen::from_value(minted).unwrap();
        assert!(!mint.seed.is_empty());
        let devices = to_js(&EngineDeviceList {
            identity_seq: 1,
            keys: vec![mint.key.clone()],
            key_version: None,
        })
        .unwrap();
        let record = alice
            .sign_identity_record(
                "2026-07-25T00:00:00.000Z".into(),
                Some("alice".into()),
                devices,
            )
            .unwrap();
        let fingerprints = verify_identity_record(record).unwrap();
        // The returned fingerprints match the engine's own.
        assert_eq!(
            serde_wasm_bindgen::from_value::<wisy_engine::EngineFingerprints>(fingerprints)
                .unwrap(),
            alice.inner.fingerprints()
        );
    }

    // ⚠⚠ A succession is a claim about two records, so it crosses as two. No single record can settle
    // it: anyone can sign a valid rotation proof with their own key and write somebody else's
    // fingerprint beside it, and a JS caller must reach for this rather than compare four fields.
    #[wasm_bindgen_test]
    fn a_succession_crosses_as_two_records_and_a_stranger_is_not_a_predecessor() {
        let old =
            WasmEngine::from_identity_seed("did:plc:alice".into(), &identity_seed(11)).unwrap();
        let next =
            WasmEngine::from_identity_seed("did:plc:alice".into(), &identity_seed(12)).unwrap();
        let mallory =
            WasmEngine::from_identity_seed("did:plc:alice".into(), &identity_seed(13)).unwrap();
        let rotated_at = "2026-07-25T01:00:00.000Z";
        let devices = |n: u64| {
            to_js(&EngineDeviceList {
                identity_seq: n,
                keys: vec![],
                key_version: None,
            })
            .unwrap()
        };
        let next_fp = next.inner.fingerprints().identity;

        let previous = old
            .sign_identity_record("2026-07-25T00:00:00.000Z".into(), None, devices(1))
            .unwrap();
        let rotated = |proof: JsValue| {
            next.sign_rotated_identity_record(
                "2026-07-25T01:00:00.000Z".into(),
                None,
                rotated_at.into(),
                proof,
                devices(2),
            )
            .unwrap()
        };

        let real = rotated(
            old.attest_successor(next_fp.clone(), rotated_at.into())
                .unwrap(),
        );
        let verified = verify_identity_successor(previous.clone(), real).unwrap();
        assert_eq!(
            serde_wasm_bindgen::from_value::<wisy_engine::EngineFingerprints>(verified)
                .unwrap()
                .identity,
            next_fp
        );

        // Mallory's own key attests to the same successor; her record is valid on its own, and it is
        // not the record `previous` names.
        let forged = rotated(
            mallory
                .attest_successor(next_fp, rotated_at.into())
                .unwrap(),
        );
        assert!(verify_identity_record(forged.clone()).is_ok());
        assert!(verify_identity_successor(previous, forged).is_err());
    }

    // A sealed display field survives the JS marshalling both ways, and a wrong channelId fails
    // closed rather than returning something.
    #[wasm_bindgen_test]
    fn channel_field_seals_and_opens_through_the_binding() {
        let sealed = seal_channel_field("chan".into(), "Ghost Market".into()).unwrap();
        assert_eq!(
            open_channel_field("chan".into(), sealed.clone()).unwrap(),
            "Ghost Market"
        );
        assert!(open_channel_field("other".into(), sealed).is_err());
    }

    // ⚠⚠ A ciphertext from the retired client stood here and protocol 5 ended it: the sealing is
    // untouched, but the `channel-name` label moved from `shadowcaster|v1|` to `wisy|v5|`, so nothing
    // that client wrote opens under this key. What it proved is pinned in `tests/kat/protocol5.json`
    // now and reproduced by `tests/kat/reference.mts` — a second author rather than a frozen one.

    /// ⚡⚡ **Choosing between invitations, across the ABI.** A joiner can be holding several and only
    /// some of them open the door; what tells them apart is the channel's own signed policy, so the
    /// question is asked of the engine rather than answered again in whichever client holds the
    /// documents.
    ///
    /// ⛔⛔ It is **not** an acceptance verdict and its name says so: what crosses is a *refusal*, or
    /// null. The epoch minted on the survivor is judged in full by `acceptEpoch`, by every reader.
    #[wasm_bindgen_test]
    fn which_capability_is_worth_spending_crosses_as_a_refusal_or_nothing() {
        let mut alice =
            WasmEngine::from_identity_seed("did:plc:alice".into(), &identity_seed(31)).unwrap();
        let mut bob =
            WasmEngine::from_identity_seed("did:plc:bob".into(), &identity_seed(32)).unwrap();
        let (am, bm) = (member(&mut alice, true), member(&mut bob, false));
        let genesis: EngineBundle = from_js(
            alice
                .provision_epoch(to_js(&params(1, None, vec![am.clone()])).unwrap())
                .unwrap(),
        )
        .unwrap();
        let record = to_js(&resolved(&alice, &am).record).unwrap();
        let ask = |cap: &EngineSignedCapability, issuer: JsValue, at: u64| -> Option<String> {
            from_js(
                capability_refusal(
                    to_js(&chan_identity()).unwrap(),
                    to_js(&genesis).unwrap(),
                    to_js(cap).unwrap(),
                    issuer,
                    at,
                )
                .unwrap(),
            )
            .unwrap()
        };

        let cap: EngineSignedCapability = from_js(
            alice
                .issue_invite_capability(
                    to_js(&chan_identity()).unwrap(),
                    to_js(&genesis).unwrap(),
                    bm.did.clone(),
                    0,
                    NOW as u64,
                )
                .unwrap(),
        )
        .unwrap();

        // ⓘ Nothing about this document stands in the way — and the *absence* crosses as an absence.
        assert_eq!(ask(&cap, record.clone(), NOW as u64), None);

        // ⛔ And every way it can be the wrong one to reach for crosses as a sentence.
        assert!(ask(&cap, JsValue::UNDEFINED, NOW as u64)
            .unwrap()
            .contains("no identity this reader could resolve"));
        assert!(ask(&cap, record.clone(), NOW as u64 + 1)
            .unwrap()
            .contains("expired or is not yet valid"));
        let moved = EngineSignedCapability {
            capability: engine::EngineAdmitCapability {
                joiner_did: "did:plc:mallory".into(),
                ..cap.capability.clone()
            },
            ..cap.clone()
        };
        assert!(ask(&moved, record, NOW as u64)
            .unwrap()
            .contains("not signed by"));
        drop(bob);
    }

    // ⚡⚡ The admission lifecycle across the ABI — the half a browser could not perform before. ⛔ No
    // epoch key crosses in any of these calls, in either direction.
    #[wasm_bindgen_test]
    fn a_gate_is_created_issued_under_and_spent_through_the_binding() {
        const SECRET: &str = "a generated code, not a chosen word";
        // ⚠⚠ **A real instant, and `u64::MAX` is not one this binding can carry.** JavaScript numbers
        // stop being exact above 2^53, so a capability whose `notAfter` is the u64 sentinel fails to
        // cross — *serialising* it, before any rule looks at it. ⛔ That is settled now: the engine
        // refuses an unrepresentable window rather than the wire growing to carry one, so the failure
        // has a name and arrives at the person who chose the value. See the boundary case below.
        // 2100-01-01T00:00:00Z
        const FAR_FUTURE: u64 = 4_102_444_800_000;

        // ⓘ A **question** gate, so the key this test names is the key the channel carries. Since
        // D32.1j a code gate's key is drawn by the engine at every height — what crosses the boundary
        // here is the gate's ABI, and a door whose key the caller states is what makes that
        // assertable. The code lifecycle itself is asserted in the Rust suite.
        let created: EngineCreatedGate =
            from_js(create_gate("question".into(), SECRET.into()).unwrap()).unwrap();
        assert_eq!(created.gate.kind, "question");

        let mut alice =
            WasmEngine::from_identity_seed("did:plc:alice".into(), &identity_seed(21)).unwrap();
        let mut bob =
            WasmEngine::from_identity_seed("did:plc:bob".into(), &identity_seed(22)).unwrap();
        let (am, bm) = (member(&mut alice, true), member(&mut bob, false));

        let gated = EnginePolicy {
            join: "gated".into(),
            gate: Some(created.gate.clone()),
            ..engine::default_policy()
        };
        let genesis_params = EngineProvisionParams {
            policy: gated.clone(),
            ..params(1, None, vec![am.clone()])
        };
        let genesis: EngineBundle = from_js(
            alice
                .provision_epoch(serde_wasm_bindgen::to_value(&genesis_params).unwrap())
                .unwrap(),
        )
        .unwrap();

        // ⓘ A free function: a gate is a key, so whoever holds the code issues and no engine is
        // involved at all.
        let cap: EngineSignedCapability = from_js(
            issue_gate_capability(
                to_js(&chan_identity()).unwrap(),
                to_js(&genesis).unwrap(),
                to_js(&created.sealed_seed).unwrap(),
                SECRET.into(),
                "did:plc:bob".into(),
                0,
                FAR_FUTURE,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(cap.capability.mode, "gate");
        assert_eq!(cap.capability.issuer, created.gate.verify_key);
        assert!(cap.capability.issuer_signing_fp.is_empty());

        let members = vec![am, bm];
        let proof: EngineAdmission = from_js(
            bob.redeem_capability(
                to_js(&cap).unwrap(),
                to_js(&genesis).unwrap(),
                to_js(&members).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(proof.redemption.epoch_number, 2);

        // ⛔ And the wrong secret opens nothing — no partial answer to inspect.
        assert!(issue_gate_capability(
            to_js(&chan_identity()).unwrap(),
            to_js(&genesis).unwrap(),
            to_js(&created.sealed_seed).unwrap(),
            "wrong".into(),
            "did:plc:bob".into(),
            0,
            1,
        )
        .is_err());

        // ⛔⛔ **The bound, at the boundary that made it necessary.** `MAX_INSTANT` is exactly
        // `Number.MAX_SAFE_INTEGER`, so the last window this engine mints is the last one a browser can
        // hold — one number, not two. ⓘ 2^53 itself is still exactly representable as an f64, which is
        // why this case can even be *expressed* here: what it asserts is that the engine refuses it,
        // not that the wire dropped it.
        let window = |not_before, not_after| {
            issue_gate_capability(
                to_js(&chan_identity()).unwrap(),
                to_js(&genesis).unwrap(),
                to_js(&created.sealed_seed).unwrap(),
                SECRET.into(),
                "did:plc:bob".into(),
                not_before,
                not_after,
            )
        };
        assert!(window(0, MAX_INSTANT).is_ok());
        assert!(window(0, MAX_INSTANT + 1).is_err());
        assert!(window(MAX_INSTANT + 1, FAR_FUTURE).is_err());

        // ⓘ And through the method form too, because a caller reaching for *never expires* is more
        // likely to be an inviting member than somebody holding a code.
        assert!(alice
            .issue_invite_capability(
                to_js(&chan_identity()).unwrap(),
                to_js(&genesis).unwrap(),
                "did:plc:bob".into(),
                0,
                MAX_INSTANT + 1,
            )
            .is_err());
    }

    #[wasm_bindgen_test]
    fn an_instant_this_browser_cannot_hold_never_reaches_a_record() {
        // ⛔⛔ **The same bound, on the two instants a client actually chooses.** A window is a caller's
        // literal; `createdAt` comes off `Date.now()` — which is exactly why it was the one left
        // unbounded, and exactly why a *wrong* clock is how it goes past the bound rather than a
        // hostile one.
        let mut alice =
            WasmEngine::from_identity_seed("did:plc:alice".into(), &identity_seed(1)).unwrap();
        let am = member(&mut alice, true);

        // ⛔⛔ **The fault itself, caught in the act, on the field that had no rule.** An epoch's date
        // past the bound does not reach a rule *here at all*: `serde_wasm_bindgen` cannot put the value
        // in a JS object, so the call dies in the **marshaller** — with no name, nothing a person can
        // act on, and no way for a caller to tell it from a bug in their own params.
        //
        // ⚡⚡ **Which is the whole argument for the bound living in the protocol.** This runtime cannot
        // even express the bad record, so it can never be the one that refuses it by name; the runtimes
        // that carry `u64` exactly (N-API, uniffi) hand it straight to the engine, and *that* is where
        // the named refusal has to be — and is.
        let dated = |created_at: u64| {
            let mut p = params(1, None, vec![am.clone()]);
            p.created_at = created_at;
            to_js(&p)
        };
        for claimed in [MAX_INSTANT + 1, u64::MAX] {
            assert!(
                dated(claimed).is_err(),
                "{claimed} cannot cross this boundary at all"
            );
        }
        // ⓘ The positive control is the bound itself: it crosses, and the engine mints at it. ⇒ what
        // fails above is being **past** the last instant a JavaScript number holds exactly.
        assert!(alice.provision_epoch(dated(MAX_INSTANT).unwrap()).is_ok());

        // ⛔⛔ **And the one argument in this whole binding that crosses as an `f64`.** `as u64` is a
        // saturation, not a conversion: without the check, `NaN` and `-1` both mint a device key dated
        // 1970 and nothing downstream can tell. ⓘ `MAX_SAFE_INTEGER` itself is refused here for the
        // *engine's* reason — a device key's `notAfter` is derived, so its window would end past the
        // bound even though its `createdAt` does not.
        assert!(alice.mint_device_key("dev".into(), NOW).is_ok());
        for bad in [f64::NAN, -1.0, 0.5, f64::INFINITY, MAX_INSTANT as f64 + 2.0] {
            assert!(
                alice.mint_device_key("dev".into(), bad).is_err(),
                "{bad} is not an instant"
            );
        }
    }

    fn chan_identity() -> EngineChannelIdentity {
        EngineChannelIdentity {
            founded_by: "did:plc:alice".into(),
            channel_id: "chan".into(),
        }
    }
}
