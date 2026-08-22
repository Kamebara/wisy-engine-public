//! Node.js (N-API) binding for the Wisy engine.
//!
//! A thin wrapper over [`wisy_engine`]: it adds no cryptography, only marshalling. The opaque
//! [`Engine`] holds a [`wisy_engine::Engine`] — its private identity key and every held epoch key stay
//! in native memory and never cross to JS. When the JS object is garbage-collected the native engine is
//! dropped, zeroizing the held keys.
//!
//! Compound values cross via `serde` (`Env::to_js_value` / `Env::from_js_value`): object keys are
//! `camelCase` and byte fields are Node `Buffer`s. Numbers (`epochNumber`, `pos`, `createdAt`) are plain
//! JS `number`s — all engine values are well under 2^53. Every fallible call throws a JS `Error` whose
//! message is the engine's fixed, secret-free string.
//!
//! Reusing the engine's own serde DTOs means the binding needs no duplicate structs; the compound
//! params/returns are typed `any` in the generated `.d.ts` for now, and `wisy-core` / `wisy-cli` layer
//! their own typed wrappers over this surface.

use napi::bindgen_prelude::*;
use napi::{Env, JsUnknown};
use napi_derive::napi;

use wisy_engine as engine;

/// Map any engine error into a JS `Error`. The engine's messages are fixed and secret-free.
///
/// ⚠ **The message is the contract on this boundary**, `UnsupportedVersion`'s already was, and N-API's
/// `Status` is a closed enum with no room for a code of our own. ⇒ a caller that wants to tell *the
/// device has no randomness* from *your input was wrong* matches
/// `"operating-system randomness is unavailable"`, which is a fixed string this crate's tests pin.
///
/// ⛔⛔ **And this binding is the one that still works that way.** The wasm binding names every
/// refusal in the thrown `Error`'s `name`, and UniFFI gives each its own case — both structural, both
/// unaffected by a reworded sentence. Here `error.code` is whatever N-API's `Status` says, which is
/// `GenericFailure` for every engine verdict there is. ⓘ Its consumers are `wisy-core`, which is
/// key-blind and never opens an account-keyed seal, and the retired `wisy-cli`; closing it needs
/// either `napi::Error<String>` across every `#[napi]` signature or an `Env`-thrown object, and
/// neither is a change to make in passing. See [[Q33]].
fn to_napi(err: impl std::fmt::Display) -> Error {
    Error::from_reason(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⚡ The mapping, asserted where it can be — a JS test cannot make the platform lose its
    /// randomness, so what is pinned here is the sentence a JS caller will be matching on.
    #[test]
    fn a_platform_with_no_randomness_crosses_as_its_own_fixed_sentence() {
        assert_eq!(
            to_napi(engine::EngineError::RandomnessUnavailable).reason,
            "operating-system randomness is unavailable"
        );
    }
}

/// A session identity plus the epoch keys it currently holds. The private key material lives in native
/// memory and is never exposed to JS; dropping the JS object drops it (zeroizing the held keys).
#[napi(js_name = "Engine")]
pub struct NodeEngine {
    inner: engine::Engine,
}

#[napi]
impl NodeEngine {
    /// Load an identity from the `identitySeed` half of its DNA backup: 32 bytes from which the
    /// Ed25519 signing key and the P-256 self-seal key are both derived. Throws on a wrong length.
    #[napi(factory, js_name = "fromIdentitySeed")]
    pub fn from_identity_seed(did: String, identity_seed: Buffer) -> Result<NodeEngine> {
        Ok(NodeEngine {
            inner: engine::Engine::from_identity_seed(did, &identity_seed).map_err(to_napi)?,
        })
    }

    /// Open a session on an **endorsed device**: this device's own seed, the account's published
    /// identity record, and the published keyring that addresses the account key to it.
    ///
    /// ⛔⛔ **No identity seed goes in and none exists here.** Delegated surfaces only — see
    /// `wisy_protocol::delegation` for the list and, more to the point, the refusals.
    #[napi(factory, js_name = "fromDeviceKey")]
    pub fn from_device_key(
        env: Env,
        published: JsUnknown,
        renewals: JsUnknown,
        key_id: String,
        device_seed: Buffer,
        keyring: JsUnknown,
        now_ms: f64,
    ) -> Result<NodeEngine> {
        let published: engine::EngineIdentityRecord = env.from_js_value(published)?;
        let renewals: Vec<engine::EngineDeviceRenewal> = env.from_js_value(renewals)?;
        let keyring: engine::EngineKeyring = env.from_js_value(keyring)?;
        Ok(NodeEngine {
            inner: engine::Engine::from_device_key(
                &published,
                &renewals,
                &key_id,
                &device_seed,
                &keyring,
                now_ms as u64,
            )
            .map_err(to_napi)?,
        })
    }

    /// Carry **this** device's key forward, without asking the account for anything.
    ///
    /// ⚠⚠ Store `seed` under `keyId` before publishing `renewal`.
    #[napi(js_name = "renewDeviceKey")]
    pub fn renew_device_key(
        &mut self,
        env: Env,
        published: JsUnknown,
        renewals: JsUnknown,
        created_at: f64,
    ) -> Result<JsUnknown> {
        let published: engine::EngineIdentityRecord = env.from_js_value(published)?;
        let renewals: Vec<engine::EngineDeviceRenewal> = env.from_js_value(renewals)?;
        env.to_js_value(
            &self
                .inner
                .renew_device_key(&published, &renewals, created_at as u64)
                .map_err(to_napi)?,
        )
    }

    /// Finish the enrollment ceremony **and open the session it produced**, in one call.
    ///
    /// ⚡ The grant is the bootstrap for one window only — between publishing the record and
    /// re-publishing the keyring. From the next session on this is `fromDeviceKey`.
    #[napi(factory, js_name = "fromDeviceEnrollment")]
    pub fn from_device_enrollment(
        env: Env,
        staged_seed: Buffer,
        claim: JsUnknown,
        grant: JsUnknown,
        published: JsUnknown,
        now_ms: f64,
    ) -> Result<NodeEngine> {
        let claim: engine::EngineEnrollmentClaim = env.from_js_value(claim)?;
        let grant: engine::EngineEnrollmentGrant = env.from_js_value(grant)?;
        let published: engine::EngineIdentityRecord = env.from_js_value(published)?;
        Ok(NodeEngine {
            inner: engine::Engine::from_device_enrollment(
                &staged_seed,
                &claim,
                &grant,
                &published,
                now_ms as u64,
            )
            .map_err(to_napi)?,
        })
    }

    // --- identity ----------------------------------------------------------

    /// This identity's DID.
    #[napi(getter)]
    pub fn did(&self) -> String {
        self.inner.did().to_string()
    }

    /// The raw uncompressed SEC1 self-seal ECDH public point (65 bytes).
    #[napi(js_name = "ecdhPublic")]
    pub fn ecdh_public(&self) -> Buffer {
        self.inner.ecdh_public().into()
    }

    /// The raw Ed25519 signing public key (32 bytes).
    #[napi(js_name = "signingPublic")]
    pub fn signing_public(&self) -> Buffer {
        self.inner.signing_public().into()
    }

    /// The four identity fingerprints.
    #[napi(js_name = "fingerprints")]
    pub fn fingerprints(&self, env: Env) -> Result<JsUnknown> {
        env.to_js_value(&self.inner.fingerprints())
    }

    /// This identity's Shadow Seal (readable code + QR) to compare out of band.
    #[napi(js_name = "shadowSeal")]
    pub fn shadow_seal(&self, env: Env) -> Result<JsUnknown> {
        env.to_js_value(&self.inner.shadow_seal())
    }

    // --- signed identity record --------------------------------------------

    /// Mint a device key: `{ seed, key }`.
    ///
    /// ⚠⚠ `seed` is the one secret this engine hands out and the host must store it secretly — a
    /// device key is deliberately not reachable from the DNA backup, so nothing else can reproduce it.
    #[napi(js_name = "mintDeviceKey")]
    pub fn mint_device_key(
        &mut self,
        env: Env,
        device_id: String,
        created_at: BigInt,
    ) -> Result<JsUnknown> {
        env.to_js_value(
            &self
                .inner
                .mint_device_key(&device_id, created_at.get_u64().1)
                .map_err(to_napi)?,
        )
    }

    /// As an **authorised** device: take a second machine into this account.
    ///
    /// `account` is this account's own `{ did, identitySeed, vaultSeed }`, handed back in from
    /// wherever the host staged it; the engine checks the identity half against the identity it
    /// already is. ⚡ Both seeds, because one of them is not an account. `current` is the identity
    /// record read from the account's **own server**, and this device must be the identity it
    /// publishes.
    ///
    /// Returns `{ key, grant }`. ⚠⚠ **Publish `key` first and hand `grant` over second** — the
    /// proposing device reads the published record before it installs anything.
    #[napi(js_name = "endorseDeviceEnrollment")]
    pub fn endorse_device_enrollment(
        &self,
        env: Env,
        keyring: JsUnknown,
        claim: JsUnknown,
        current: JsUnknown,
        now_ms: BigInt,
    ) -> Result<JsUnknown> {
        let keyring: engine::EngineKeyring = env.from_js_value(keyring)?;
        let claim: engine::EngineEnrollmentClaim = env.from_js_value(claim)?;
        let current: engine::EngineIdentityRecord = env.from_js_value(current)?;
        env.to_js_value(
            &self
                .inner
                .endorse_device_enrollment(&keyring, &claim, &current, now_ms.get_u64().1)
                .map_err(to_napi)?,
        )
    }

    /// Publish this account's key to exactly `recipients`, and to the account's own scalar.
    ///
    /// ⚡ The version moves only when the set **loses** a device — see
    /// `Engine::address_account_key`. Pass `null` for `current` on an account with no keyring yet.
    #[napi(js_name = "addressAccountKey")]
    pub fn address_account_key(
        &self,
        env: Env,
        current: JsUnknown,
        recipients: JsUnknown,
        renewals: JsUnknown,
        now_ms: f64,
    ) -> Result<JsUnknown> {
        let current: Option<engine::EngineKeyring> = env.from_js_value(current)?;
        let recipients: Vec<engine::EngineDeviceKey> = env.from_js_value(recipients)?;
        let renewals: Vec<engine::EngineDeviceRenewal> = env.from_js_value(renewals)?;
        env.to_js_value(
            &self
                .inner
                .address_account_key(current.as_ref(), &recipients, &renewals, now_ms as u64)
                .map_err(to_napi)?,
        )
    }

    /// Every branch of one channel whose root this session holds — what a history transfer is chosen
    /// from.
    #[napi(js_name = "shareableHistory")]
    pub fn shareable_history(&self, env: Env, channel: JsUnknown) -> Result<JsUnknown> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        env.to_js_value(&self.inner.shareable_history(&channel))
    }

    /// Wrap the roots of `branchIds` to one device this account **currently publishes**.
    ///
    /// ⛔⛔ Enrolling a device does not give it the past; this is the separate act that does. No
    /// identity seed, no vault seed, no account key. ⚠ Branches this session does not hold are
    /// skipped, so `partial history` is reported rather than guessed.
    #[napi(js_name = "shareHistory")]
    pub fn share_history(
        &self,
        env: Env,
        channel: JsUnknown,
        branch_ids: Vec<String>,
        published: JsUnknown,
        key_id: String,
        now_ms: f64,
    ) -> Result<JsUnknown> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        let published: engine::EngineIdentityRecord = env.from_js_value(published)?;
        env.to_js_value(
            &self
                .inner
                .share_history(&channel, &branch_ids, &published, &key_id, now_ms as u64)
                .map_err(to_napi)?,
        )
    }

    /// Take up roots a sibling device shared, each against the record this engine has already
    /// accepted. Answers with the branches whose roots came up.
    #[napi(js_name = "takeHistory")]
    pub fn take_history(
        &mut self,
        env: Env,
        channel: JsUnknown,
        shared: JsUnknown,
    ) -> Result<JsUnknown> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        let shared: Vec<engine::EngineSharedEpoch> = env.from_js_value(shared)?;
        env.to_js_value(
            &self
                .inner
                .take_history(&channel, &shared)
                .map_err(to_napi)?,
        )
    }

    /// Withdraw one device: the record that says so and the keyring that stops addressing it, built
    /// together. ⚠⚠ Publish the `keyring` first, then the `record`.
    ///
    /// ⛔ Two of three — a successor epoch is still owed in every channel the account is in.
    #[napi(js_name = "revokeDevice")]
    #[allow(clippy::too_many_arguments)]
    pub fn revoke_device(
        &self,
        env: Env,
        current: JsUnknown,
        keyring: JsUnknown,
        renewals: JsUnknown,
        key_id: String,
        revoked_at: f64,
        created_at: String,
    ) -> Result<JsUnknown> {
        let current: engine::EngineIdentityRecord = env.from_js_value(current)?;
        let keyring: engine::EngineKeyring = env.from_js_value(keyring)?;
        let renewals: Vec<engine::EngineDeviceRenewal> = env.from_js_value(renewals)?;
        env.to_js_value(
            &self
                .inner
                .revoke_device(
                    &current,
                    &keyring,
                    &renewals,
                    &key_id,
                    revoked_at as u64,
                    &created_at,
                )
                .map_err(to_napi)?,
        )
    }

    /// Take up the account key a published keyring carries, and return the version now in force.
    ///
    /// ⛔ `recordKeyVersion` is the `keyVersion` off the account's **signed** identity record; a
    /// keyring below it is refused, which is what stops a host undoing a revoke by serving an old one.
    #[napi(js_name = "adoptAccountKey")]
    pub fn adopt_account_key(
        &mut self,
        env: Env,
        keyring: JsUnknown,
        record_key_version: Option<u32>,
    ) -> Result<u32> {
        let keyring: engine::EngineKeyring = env.from_js_value(keyring)?;
        self.inner
            .adopt_account_key(&keyring, record_key_version)
            .map_err(to_napi)
    }

    /// Take up a **past** version of the account key, so state sealed before a rotation opens again.
    ///
    /// ⛔ It admits a key and moves nothing: a keyring at or above the current version is refused, so
    /// this can never walk a live session backwards.
    #[napi(js_name = "adoptPastAccountKey")]
    pub fn adopt_past_account_key(&mut self, env: Env, keyring: JsUnknown) -> Result<u32> {
        let keyring: engine::EngineKeyring = env.from_js_value(keyring)?;
        self.inner.adopt_past_account_key(&keyring).map_err(to_napi)
    }

    /// Which version of the account key this session seals and opens under.
    #[napi(js_name = "accountKeyVersion")]
    pub fn account_key_version(&self) -> u32 {
        self.inner.account_key_version()
    }

    /// Every account key version this session holds, lowest first.
    #[napi(js_name = "accountKeyVersions")]
    pub fn account_key_versions(&self) -> Vec<u32> {
        self.inner.account_key_versions()
    }

    /// Whether this session holds the account's identity key rather than one device's.
    #[napi(js_name = "isAccount")]
    pub fn is_account(&self) -> bool {
        self.inner.is_account()
    }

    /// The device key id this session acts under, or `null` on the account itself.
    #[napi(js_name = "actingKeyId")]
    pub fn acting_key_id(&self) -> Option<String> {
        self.inner.acting_key_id()
    }

    /// The key this session signs epochs, capabilities, redemptions and fork statements with.
    #[napi(js_name = "actingSigningPublic")]
    pub fn acting_signing_public(&self) -> Buffer {
        self.inner.acting_signing_public().into()
    }

    /// Reproduce a device key from the seed the host stored, and hold it under `keyId`.
    ///
    /// ⚠⚠ **Returns the channels where a wrap addressed to this key would not open — do not drop it.**
    /// An epoch accepted before the key arrived unwraps here, with no call of its own to fail, so a
    /// minter who wrote this device a ciphertext that decrypts to nothing looks exactly like one who
    /// never addressed it. Each entry is `{ channel, epochId, reason }`; an empty array is ordinary.
    #[napi(js_name = "loadDeviceKey")]
    pub fn load_device_key(
        &mut self,
        env: Env,
        key_id: String,
        seed: Uint8Array,
    ) -> Result<JsUnknown> {
        env.to_js_value(
            &self
                .inner
                .load_device_key(&key_id, seed.as_ref())
                .map_err(to_napi)?,
        )
    }

    /// Whether this engine can open a wrap addressed to `keyId`.
    #[napi(js_name = "holdsDeviceKey")]
    pub fn holds_device_key(&self, key_id: String) -> bool {
        self.inner.holds_device_key(&key_id)
    }

    /// Drop one device key pair — the erasure half of D37's schedule.
    #[napi(js_name = "forgetDeviceKey")]
    pub fn forget_device_key(&mut self, key_id: String) {
        self.inner.forget_device_key(&key_id);
    }

    /// Build and sign this identity's public crypto-identity record (fresh, un-rotated).
    ///
    /// `devices` is `{ identitySeq, keys }` — the packages from `mintDeviceKey`, and a counter that
    /// only ever climbs: an epoch that cites an older copy of this record is refused against it (D43).
    #[napi(js_name = "signIdentityRecord")]
    pub fn sign_identity_record(
        &self,
        env: Env,
        created_at: String,
        handle: Option<String>,
        devices: JsUnknown,
    ) -> Result<JsUnknown> {
        let devices: engine::EngineDeviceList = env.from_js_value(devices)?;
        env.to_js_value(
            &self
                .inner
                .sign_identity_record(&created_at, handle.as_deref(), devices)
                .map_err(to_napi)?,
        )
    }

    /// Build and sign a rotated identity record continuing from a previous identity. `rotation` is the
    /// proof from the previous identity's `attestSuccessor`.
    #[napi(js_name = "signRotatedIdentityRecord")]
    pub fn sign_rotated_identity_record(
        &self,
        env: Env,
        created_at: String,
        handle: Option<String>,
        rotated_at: String,
        rotation: JsUnknown,
        devices: JsUnknown,
    ) -> Result<JsUnknown> {
        let rotation: engine::EngineRotationProof = env.from_js_value(rotation)?;
        let devices: engine::EngineDeviceList = env.from_js_value(devices)?;
        env.to_js_value(
            &self
                .inner
                .sign_rotated_identity_record(
                    &created_at,
                    handle.as_deref(),
                    &rotated_at,
                    rotation,
                    devices,
                )
                .map_err(to_napi)?,
        )
    }

    /// As the PREVIOUS identity, attest to a successor identity fingerprint (rotation continuity).
    #[napi(js_name = "attestSuccessor")]
    pub fn attest_successor(
        &self,
        env: Env,
        new_identity_fp: String,
        rotated_at: String,
    ) -> Result<JsUnknown> {
        env.to_js_value(
            &self
                .inner
                .attest_successor(&new_identity_fp, &rotated_at)
                .map_err(to_napi)?,
        )
    }

    // --- epoch lifecycle ---------------------------------------------------

    /// Provision a fresh epoch: wrap the root to every live device key of every member, sign the
    /// bundle, and HOLD the root. Throws if there are no members or the minter is not one of them.
    #[napi(js_name = "provisionEpoch")]
    pub fn provision_epoch(&mut self, env: Env, params: JsUnknown) -> Result<JsUnknown> {
        let params: engine::EngineProvisionParams = env.from_js_value(params)?;
        let bundle = self.inner.provision_epoch(params).map_err(to_napi)?;
        env.to_js_value(&bundle)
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
    #[napi(js_name = "acceptEpoch")]
    pub fn accept_epoch(&mut self, env: Env, params: JsUnknown) -> Result<JsUnknown> {
        let params: engine::EngineAcceptParams = env.from_js_value(params)?;
        let accepted = self.inner.accept_epoch(params).map_err(to_napi)?;
        env.to_js_value(&accepted)
    }

    /// Where one channel's accepted chain currently ends, or `null` if this engine accepted none of it.
    #[napi(js_name = "channelHead")]
    pub fn channel_head(&self, env: Env, channel: JsUnknown) -> Result<JsUnknown> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        env.to_js_value(&self.inner.channel_head(&channel))
    }

    /// Sign a withdrawal: disown whatever this identity minted at the slot one record sits in, and
    /// yield to that record. Returns the signed `EngineForkStatement` to publish, and reads it into
    /// this engine's own evidence.
    ///
    /// ⚠⚠ **Irrevocable, and there is no revocation call.** It disowns the *slot* and never a named
    /// record of this minter's — a minter who published two rivals would otherwise withdraw one and
    /// keep the other.
    #[napi(js_name = "withdrawAt")]
    pub fn withdraw_at(
        &mut self,
        env: Env,
        channel: JsUnknown,
        height: BigInt,
        parent: Option<String>,
    ) -> Result<JsUnknown> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        let statement = self
            .inner
            .withdraw_at(&channel, height.get_u64().1, parent.as_deref())
            .map_err(to_napi)?;
        env.to_js_value(&statement)
    }

    /// Sign a vote carrying one rival at a contested height. `k = ⌊n/2⌋ + 1` of them move the tip.
    #[napi(js_name = "voteFor")]
    pub fn vote_for(
        &mut self,
        env: Env,
        channel: JsUnknown,
        branch_id: String,
    ) -> Result<JsUnknown> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        let statement = self.inner.vote_for(&channel, &branch_id).map_err(to_napi)?;
        env.to_js_value(&statement)
    }

    /// Read somebody's withdrawal into this channel's evidence.
    ///
    /// ⚠ Three answers, not two. A statement about a record this engine has not accepted is *not yet*
    /// — fetch it and hand the same statement in again. A statement whose slot or signer the records
    /// contradict is invalid and nothing is stored.
    #[napi(js_name = "acceptWithdrawal")]
    pub fn accept_withdrawal(&mut self, env: Env, statement: JsUnknown) -> Result<()> {
        let statement: engine::EngineForkStatement = env.from_js_value(statement)?;
        self.inner.accept_withdrawal(&statement).map_err(to_napi)
    }

    /// Read somebody's vote into this channel's evidence.
    #[napi(js_name = "acceptVote")]
    pub fn accept_vote(&mut self, env: Env, statement: JsUnknown) -> Result<()> {
        let statement: engine::EngineForkStatement = env.from_js_value(statement)?;
        self.inner.accept_vote(&statement).map_err(to_napi)
    }

    /// Seal one channel's acceptance state to this identity, for reload after a restart. Only the same
    /// identity can load it back; an altered byte fails closed. ⚠ Authenticated, never fresh — a host
    /// that replays an older checkpoint rewinds only its own view.
    #[napi(js_name = "exportChannelCheckpoint")]
    pub fn export_channel_checkpoint(&self, env: Env, channel: JsUnknown) -> Result<JsUnknown> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        let sealed = self
            .inner
            .export_channel_checkpoint(&channel)
            .map_err(to_napi)?;
        env.to_js_value(&sealed)
    }

    /// Move a checkpoint sealed under an older account key version onto the current one.
    ///
    /// ⚡ Does not touch the session, so it is safe to run over a whole store: a stored position is
    /// re-sealed as bytes rather than imported, and a live chain is never rolled back to it.
    #[napi(js_name = "resealChannelCheckpoint")]
    pub fn reseal_channel_checkpoint(&self, env: Env, sealed: JsUnknown) -> Result<JsUnknown> {
        let sealed: engine::EngineSealedField = env.from_js_value(sealed)?;
        env.to_js_value(
            &self
                .inner
                .reseal_channel_checkpoint(&sealed)
                .map_err(to_napi)?,
        )
    }

    /// Load a channel's acceptance state this identity sealed earlier; returns the resumed head.
    /// Throws if the engine already holds state for the channel — an import never rolls a live chain
    /// back.
    #[napi(js_name = "importChannelCheckpoint")]
    pub fn import_channel_checkpoint(&mut self, env: Env, sealed: JsUnknown) -> Result<JsUnknown> {
        let sealed: engine::EngineSealedField = env.from_js_value(sealed)?;
        let head = self
            .inner
            .import_channel_checkpoint(&sealed)
            .map_err(to_napi)?;
        env.to_js_value(&head)
    }

    /// Whether this engine currently holds the key for one channel's epoch.
    ///
    /// ⚠⚠ An epoch is named by its channel **and** its id: an `epochId` is a string its minter chooses
    /// and nothing makes it unique across channels.
    ///
    /// ⚠⚠ **Throws where two accepted records carry that `epochId`.** A minter chooses the id, so two
    /// rivals at a contested height can share one — and *which of them* is a question this engine
    /// will not answer by guessing. Use `holdsBranch` where the answer must exist.
    #[napi(js_name = "holdsEpoch")]
    pub fn holds_epoch(&self, env: Env, channel: JsUnknown, epoch_id: String) -> Result<bool> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        self.inner.holds_epoch(&channel, &epoch_id).map_err(to_napi)
    }

    /// Whether the root of one **accepted record** is held, named by its branch id (`branchId`).
    #[napi(js_name = "holdsBranch")]
    pub fn holds_branch(&self, env: Env, channel: JsUnknown, branch_id: String) -> Result<bool> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        Ok(self.inner.holds_branch(&channel, &branch_id))
    }

    /// The code that opens one accepted record's gate — the invitation a member passes on (D32.1j).
    ///
    /// ⚡ Holding the root **is** the membership test, so there is no permission check: a non-member
    /// holds no root and gets an error. ⓘ `null` where the door is not a rotating code gate.
    ///
    /// ⛔⛔ **Never log, screenshot or persist what this returns.** It is the channel's next
    /// invitation, and one entry is exactly what it is worth.
    #[napi(js_name = "readGateCode")]
    pub fn read_gate_code(
        &self,
        env: Env,
        channel: JsUnknown,
        branch_id: String,
    ) -> Result<Option<String>> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        self.inner
            .read_gate_code(&channel, &branch_id)
            .map_err(to_napi)
    }

    /// Drop a single held epoch key and every secret derived from it (zeroized). No-op if not held.
    ///
    /// ⚠⚠ **Throws rather than doing nothing** where the `epochId` names two records: being told a
    /// key is gone when it is not is the worst answer this call can give.
    #[napi(js_name = "forgetEpoch")]
    pub fn forget_epoch(&mut self, env: Env, channel: JsUnknown, epoch_id: String) -> Result<()> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        self.inner
            .forget_epoch(&channel, &epoch_id)
            .map_err(to_napi)?;
        Ok(())
    }

    /// Drop one **accepted record's** root and its chains, named by branch id, leaving every other
    /// branch of the channel as it was.
    #[napi(js_name = "forgetBranch")]
    pub fn forget_branch(&mut self, env: Env, channel: JsUnknown, branch_id: String) -> Result<()> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        self.inner.forget_branch(&channel, &branch_id);
        Ok(())
    }

    /// Drop every held epoch key (each zeroized).
    #[napi(js_name = "forgetAllEpochs")]
    pub fn forget_all_epochs(&mut self) {
        self.inner.forget_all_epochs();
    }

    // --- messages (v2 ratchet) --------------------------------------------

    /// Seal a message under a held epoch key. `keyId` is which published device **key id** is sending.
    /// Throws if the key is not held, or if the epoch has not been accepted at a record yet — a
    /// message is sealed on that record's address, so there is nothing to send on before it exists.
    ///
    /// ⚠⚠ **No `pos` argument, and there must not be one.** The send counter is engine state: a
    /// caller-owned counter that restarts writes two messages at one coordinate under one key. The
    /// position used comes back on the message.
    ///
    /// ⚠⚠ **A key id, not the `deviceId` a device was minted under** — different values with different
    /// lifetimes, and the rule admitting a sender checks the key id the epoch's snapshot lists.
    ///
    /// ⚠⚠ `channelId` names the key and is deliberately **not** carried on the returned message: a
    /// channel id beside a ciphertext is the identifier `branchTag` exists to keep off a record.
    ///
    /// ⚠⚠ **No `epochId` argument either, and there must not be one.** The branch a message is sealed
    /// on is a branch id the engine derived from its own canonicalization; a caller naming an
    /// epoch was a caller choosing the key schedule its own message would be judged under, which is
    /// the input the receive side has refused since the `branchTag` selector landed (D57).
    #[napi(js_name = "sealMessage")]
    pub fn seal_message(
        &mut self,
        env: Env,
        channel: JsUnknown,
        key_id: String,
        plaintext: Buffer,
    ) -> Result<JsUnknown> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        let sealed = self
            .inner
            .seal_message(&channel, &key_id, &plaintext)
            .map_err(to_napi)?;
        env.to_js_value(&sealed)
    }

    /// Open a sealed message. Throws if no held root of this channel answers the tag it was filed
    /// under, if its sender is not one the branch's signed member set names, if its position is
    /// further ahead of the chain than a chain may jump, or if authentication fails.
    ///
    /// ⚠⚠ **Takes no branch argument, and must not be given one** — the branch feeds a key derivation
    /// and the AAD, so naming it would be choosing the key schedule rather than identifying it (D57).
    ///
    /// ⓘ A message that fails to authenticate changes nothing: the chain, its retained keys and every
    /// consumed position are left as they were.
    #[napi(js_name = "openMessage")]
    pub fn open_message(&mut self, env: Env, channel: JsUnknown, msg: JsUnknown) -> Result<Buffer> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        let msg: engine::EngineSealedMessage = env.from_js_value(msg)?;
        Ok(self
            .inner
            .open_message(&channel, &msg)
            .map_err(to_napi)?
            .into())
    }

    // --- quoting across an epoch boundary ---------------------------------

    /// Seal a fragment of `parent` under the epoch `parent` itself was written in.
    ///
    /// ⚠⚠ The reply carrying it is an ordinary `sealMessage` on the current tip; this is only the
    /// quotation inside it. No epoch, branch or root is named.
    #[napi(js_name = "sealQuote")]
    pub fn seal_quote(
        &self,
        env: Env,
        channel: JsUnknown,
        key_id: String,
        parent: JsUnknown,
        fragment: Uint8Array,
    ) -> Result<JsUnknown> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        let parent: engine::EngineSealedMessage = env.from_js_value(parent)?;
        env.to_js_value(
            &self
                .inner
                .seal_quote(&channel, &key_id, &parent, fragment.as_ref())
                .map_err(to_napi)?,
        )
    }

    /// Open a quoted fragment. Throws `encrypted history: …` when this device holds no key of the
    /// epoch it was written under — a lock rather than a failure.
    #[napi(js_name = "openQuote")]
    pub fn open_quote(&self, env: Env, channel: JsUnknown, quote: JsUnknown) -> Result<Buffer> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        let quote: engine::EngineSealedQuote = env.from_js_value(quote)?;
        Ok(self
            .inner
            .open_quote(&channel, &quote)
            .map_err(to_napi)?
            .into())
    }

    // --- metadata-privacy references --------------------------------------

    /// The per-epoch members-only channel pseudonym for a held epoch. Throws if the key is not held.
    #[napi(js_name = "channelTag")]
    pub fn channel_tag(&self, env: Env, channel: JsUnknown, epoch_id: String) -> Result<String> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        self.inner.channel_tag(&channel, &epoch_id).map_err(to_napi)
    }

    /// Found a Space: draw its entropy, sign its genesis, and return the record to publish.
    ///
    /// ⚡ The nonce is the engine's, not the caller's — it is what separates two Spaces one account
    /// founds in the same second, and a host that could supply it could supply a constant.
    #[napi(js_name = "foundSpace")]
    pub fn found_space(&self, env: Env, created_at: String) -> Result<JsUnknown> {
        env.to_js_value(&self.inner.found_space(&created_at).map_err(to_napi)?)
    }

    /// Sign a Space's display record under this identity's key.
    ///
    /// ⚠ Does not check that this identity is authorised — nothing here can. `verifySpaceProfile` is
    /// what decides, and every reader applies it, including this author's own next session.
    #[napi(js_name = "signSpaceProfile")]
    pub fn sign_space_profile(&self, env: Env, draft: JsUnknown) -> Result<JsUnknown> {
        let draft: engine::EngineSpaceProfileDraft = env.from_js_value(draft)?;
        env.to_js_value(&self.inner.sign_space_profile(&draft).map_err(to_napi)?)
    }

    /// Sign a Space's authority record — which keys may speak for it — under this identity's key.
    #[napi(js_name = "signSpacePolicy")]
    pub fn sign_space_policy(&self, env: Env, draft: JsUnknown) -> Result<JsUnknown> {
        let draft: engine::EngineSpacePolicyDraft = env.from_js_value(draft)?;
        env.to_js_value(&self.inner.sign_space_policy(&draft).map_err(to_napi)?)
    }

    /// Sign a step of a Space's **founding** authority onto a successor key.
    ///
    /// ⛔⛔ **A move, not an addition.** Once the result is published, the key that signed it is
    /// retired and only the successor may sign what comes next — including the next transition. There
    /// is no undo, and a surface offering this owes somebody that sentence before the press.
    ///
    /// ⚠ **What comes back is half a record.** `nextSignature` is zero-filled until the receiving
    /// device has run `acceptSpaceFounderTransition` over these exact fields.
    #[napi(js_name = "signSpaceFounderTransition")]
    pub fn sign_space_founder_transition(&self, env: Env, draft: JsUnknown) -> Result<JsUnknown> {
        let draft: engine::EngineSpaceFounderTransitionDraft = env.from_js_value(draft)?;
        env.to_js_value(
            &self
                .inner
                .sign_space_founder_transition(&draft)
                .map_err(to_napi)?,
        )
    }

    /// Accept a founder transition under the key it hands the Space's authority to.
    ///
    /// ⛔⛔ **The half that makes it a decision rather than a proposal.** The retiring key signs a
    /// *position* — the pinned policy link, the pinned revision, the seq floor — and a key the
    /// account has retired can sign any number of positions and grind their ids. This says *this
    /// exact one*, over the whole of what the predecessor signed.
    #[napi(js_name = "acceptSpaceFounderTransition")]
    pub fn accept_space_founder_transition(
        &self,
        env: Env,
        transition: JsUnknown,
    ) -> Result<JsUnknown> {
        let transition: engine::EngineSpaceFounderTransition = env.from_js_value(transition)?;
        env.to_js_value(
            &self
                .inner
                .accept_space_founder_transition(&transition)
                .map_err(to_napi)?,
        )
    }

    /// Seal what this reader has **proved** about a Space's founding authority.
    ///
    /// ⛔⛔ **Only ever written from a reading that stands `current`** — a floor written under a lag
    /// would pin a key the account had already retired, by the reader's own hand.
    ///
    /// ⚡ A shortcut, never an authority: the signed history stays the fallback, and this only stops
    /// the fallback being a *downgrade* when a repository withholds a transition it once served.
    #[napi(js_name = "sealSpaceAuthority")]
    pub fn seal_space_authority(
        &self,
        env: Env,
        genesis: JsUnknown,
        profiles: JsUnknown,
        policies: JsUnknown,
        succession: JsUnknown,
        identity: JsUnknown,
    ) -> Result<JsUnknown> {
        let genesis: engine::EngineSpaceGenesis = env.from_js_value(genesis)?;
        let profiles: Vec<engine::EngineSpaceProfile> = env.from_js_value(profiles)?;
        let policies: Vec<engine::EngineSpacePolicy> = env.from_js_value(policies)?;
        let succession: Vec<engine::EngineSpaceFounderTransition> =
            env.from_js_value(succession)?;
        let identity: Vec<engine::EngineIdentityRecord> = env.from_js_value(identity)?;
        env.to_js_value(
            &self
                .inner
                .seal_space_authority(&genesis, &profiles, &policies, &succession, &identity)
                .map_err(to_napi)?,
        )
    }

    /// Move a floor this identity sealed under an older account key version onto the current one.
    ///
    /// ⛔ It re-seals what it opened, never what it was handed.
    #[napi(js_name = "resealSpaceAuthority")]
    pub fn reseal_space_authority(&self, env: Env, field: JsUnknown) -> Result<JsUnknown> {
        let field: engine::EngineSealedField = env.from_js_value(field)?;
        env.to_js_value(&self.inner.reseal_space_authority(&field).map_err(to_napi)?)
    }

    /// Open a floor this identity sealed earlier. ⚠ Fails closed on another identity's and on any
    /// altered byte — a floor a host could write would be a host choosing which revisions a retired
    /// key gets to have signed.
    #[napi(js_name = "openSpaceAuthority")]
    pub fn open_space_authority(&self, env: Env, field: JsUnknown) -> Result<JsUnknown> {
        let field: engine::EngineSealedField = env.from_js_value(field)?;
        env.to_js_value(&self.inner.open_space_authority(&field).map_err(to_napi)?)
    }

    /// Take up a floor the **previous** identity proved, on the handover that proves it was this
    /// one's.
    ///
    /// ⛔⛔ The one moment a floor is not re-derived, so what carries it is the identity pair the
    /// transfer itself stands on. `previous`/`next` must prove the succession **and** name this
    /// engine as the successor, or this refuses — otherwise it is a signing oracle for floors.
    #[napi(js_name = "adoptSpaceAuthority")]
    pub fn adopt_space_authority(
        &self,
        env: Env,
        floor: JsUnknown,
        previous: JsUnknown,
        next: JsUnknown,
    ) -> Result<JsUnknown> {
        let floor: engine::EngineSpaceAuthorityFloor = env.from_js_value(floor)?;
        let previous: engine::EngineIdentityRecord = env.from_js_value(previous)?;
        let next: engine::EngineIdentityRecord = env.from_js_value(next)?;
        env.to_js_value(
            &self
                .inner
                .adopt_space_authority(&floor, &previous, &next)
                .map_err(to_napi)?,
        )
    }

    /// Every branch of this channel the engine can read, as `{ branchId, epochId, epochNumber,
    /// channelTag, branchTag }` — what to ask an index for, and what its answers will be filed under.
    ///
    /// ⚠ Read-only in both directions: no call takes a tag or a branch id back.
    #[napi(js_name = "readableBranchRoutes")]
    pub fn readable_branch_routes(&self, env: Env, channel: JsUnknown) -> Result<JsUnknown> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        env.to_js_value(&self.inner.readable_branch_routes(&channel))
    }

    /// Encrypt a channel reference under a held epoch key → opaque blob for a public record.
    #[napi(js_name = "encryptEpochRef")]
    pub fn encrypt_epoch_ref(
        &self,
        env: Env,
        channel: JsUnknown,
        epoch_id: String,
        reference: JsUnknown,
    ) -> Result<JsUnknown> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        let reference: engine::EngineEpochRef = env.from_js_value(reference)?;
        let out = self
            .inner
            .encrypt_epoch_ref(&channel, &epoch_id, &reference)
            .map_err(to_napi)?;
        env.to_js_value(&out)
    }

    /// Recover a channel reference from a held epoch key. Throws if not held or the blob is malformed.
    #[napi(js_name = "decryptEpochRef")]
    pub fn decrypt_epoch_ref(
        &self,
        env: Env,
        channel: JsUnknown,
        epoch_id: String,
        env_ref: JsUnknown,
    ) -> Result<JsUnknown> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        let env_ref: engine::EngineEncryptedRef = env.from_js_value(env_ref)?;
        let out = self
            .inner
            .decrypt_epoch_ref(&channel, &epoch_id, &env_ref)
            .map_err(to_napi)?;
        env.to_js_value(&out)
    }

    /// Seal a short value — a channel address — so only this identity can read it back. Keyed on the
    /// identity scalar, so it survives a DNA restore onto another machine.
    ///
    /// ⚠ Fresh bytes on every call over identical input: compare this field's presence, not its value.
    #[napi(js_name = "sealSelfIndex")]
    pub fn seal_self_index(&self, env: Env, plaintext: String) -> Result<JsUnknown> {
        env.to_js_value(&self.inner.seal_self_index(&plaintext).map_err(to_napi)?)
    }

    /// Recover a value sealed to this identity. Throws under another identity's key, which is an
    /// ordinary answer when sweeping a repository — not every record on it was sealed by this scalar.
    #[napi(js_name = "openSelfIndex")]
    pub fn open_self_index(&self, env: Env, field: JsUnknown) -> Result<String> {
        let field: engine::EngineSealedField = env.from_js_value(field)?;
        self.inner.open_self_index(&field).map_err(to_napi)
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
    #[napi(js_name = "issueInviteCapability")]
    pub fn issue_invite_capability(
        &self,
        env: Env,
        channel: JsUnknown,
        previous: JsUnknown,
        joiner_did: String,
        not_before: BigInt,
        not_after: BigInt,
    ) -> Result<JsUnknown> {
        let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
        let previous: engine::EngineBundle = env.from_js_value(previous)?;
        env.to_js_value(
            &self
                .inner
                .issue_invite_capability(
                    &channel,
                    &previous,
                    &joiner_did,
                    not_before.get_u64().1,
                    not_after.get_u64().1,
                )
                .map_err(to_napi)?,
        )
    }

    /// Spend a capability at exactly one transition, signed with this identity's own key.
    ///
    /// ⚡⚡ The joiner signs their own arrival: a capability naming somebody else is refused here.
    /// `members` is the same list that goes to `provisionEpoch`, and the member-set hash the
    /// redemption names is computed from it.
    #[napi(js_name = "redeemCapability")]
    pub fn redeem_capability(
        &self,
        env: Env,
        capability: JsUnknown,
        previous: JsUnknown,
        members: JsUnknown,
    ) -> Result<JsUnknown> {
        let capability: engine::EngineSignedCapability = env.from_js_value(capability)?;
        let previous: engine::EngineBundle = env.from_js_value(previous)?;
        let members: Vec<engine::EngineMember> = env.from_js_value(members)?;
        env.to_js_value(
            &self
                .inner
                .redeem_capability(&capability, &previous, &members)
                .map_err(to_napi)?,
        )
    }
}

// --- free functions --------------------------------------------------------

/// The rules a new channel is created with — so a caller says what it wants to differ, not all seven.
#[napi(js_name = "defaultPolicy")]
pub fn default_policy(env: Env) -> Result<JsUnknown> {
    env.to_js_value(&engine::default_policy())
}

/// Create a channel gate: `{ gate, sealedSeed }`. `kind` is `epoch-code` or `question`.
///
/// ⛔ The seed signs admissions and opens nothing — no epoch key is reachable from it, ever.
#[napi(js_name = "createGate")]
pub fn create_gate(env: Env, kind: String, secret: String) -> Result<JsUnknown> {
    env.to_js_value(&engine::create_gate(&kind, &secret).map_err(to_napi)?)
}

/// Issue a capability under a channel's gate: open the sealed seed with the secret, sign one `admit`
/// for one joiner, and drop the seed.
///
/// ⚡ No engine and no membership — a gate is a key, so whoever holds the secret can issue. ⛔ The seed
/// itself never crosses this boundary.
#[napi(js_name = "issueGateCapability")]
#[allow(clippy::too_many_arguments)]
pub fn issue_gate_capability(
    env: Env,
    channel: JsUnknown,
    previous: JsUnknown,
    sealed_seed: JsUnknown,
    secret: String,
    joiner_did: String,
    not_before: BigInt,
    not_after: BigInt,
) -> Result<JsUnknown> {
    let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
    let previous: engine::EngineBundle = env.from_js_value(previous)?;
    // ⓘ Optional since D32.1j: a code gate publishes its own envelope on the epoch record, so this
    // argument is what a **question** gate still needs and nothing else supplies it.
    let sealed: Option<engine::EngineSealedGateSeed> = env.from_js_value(sealed_seed)?;
    env.to_js_value(
        &engine::issue_gate_capability(
            &channel,
            &previous,
            sealed.as_ref(),
            &secret,
            &joiner_did,
            not_before.get_u64().1,
            not_after.get_u64().1,
        )
        .map_err(to_napi)?,
    )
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
#[napi(js_name = "capabilityRefusal")]
pub fn capability_refusal(
    env: Env,
    channel: JsUnknown,
    previous: JsUnknown,
    capability: JsUnknown,
    issuer: JsUnknown,
    at: BigInt,
) -> Result<JsUnknown> {
    let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
    let previous: engine::EngineBundle = env.from_js_value(previous)?;
    let capability: engine::EngineSignedCapability = env.from_js_value(capability)?;
    let issuer: Option<engine::EngineIdentityRecord> = env.from_js_value(issuer)?;
    env.to_js_value(
        &engine::capability_refusal(
            &channel,
            &previous,
            &capability,
            issuer.as_ref(),
            at.get_u64().1,
        )
        .map_err(to_napi)?,
    )
}

/// Verify a public crypto-identity record end to end (fingerprint consistency, own signature, and the
/// rotation proof if present). Returns the verified fingerprints; throws if verification fails.
#[napi(js_name = "verifyIdentityRecord")]
pub fn verify_identity_record(env: Env, record: JsUnknown) -> Result<JsUnknown> {
    let record: engine::EngineIdentityRecord = env.from_js_value(record)?;
    let fingerprints = engine::verify_identity_record(&record).map_err(to_napi)?;
    env.to_js_value(&fingerprints)
}

/// Every device key a verified identity record and its published successions resolve to — plus, in
/// their own fields, the devices whose succession is **unresolved** and the ones that were refused.
///
/// ⚡⚡ **What a device list must be built from, and the reason is that `keys` alone cannot say
/// *contested*.** A device with two genuine successors carries no key at all, so a list built from
/// keys shows it as absent — which reads as expired or offline, invites the one useless response,
/// and names the wrong party. ⇒ `contested` is a field, and the row it produces is its own state.
#[napi(js_name = "resolveDeviceKeys")]
pub fn resolve_device_keys(env: Env, record: JsUnknown, renewals: JsUnknown) -> Result<JsUnknown> {
    let record: engine::EngineIdentityRecord = env.from_js_value(record)?;
    let renewals: Vec<engine::EngineDeviceRenewal> = env.from_js_value(renewals)?;
    let resolved = engine::resolve_device_keys(&record, &renewals).map_err(to_napi)?;
    env.to_js_value(&resolved)
}

/// The record id of a verified identity record — what a minter cites about a member, and what every
/// reader derives for itself when it checks that citation (D64).
///
/// ⚠⚠ **It is a name for what the author signed, and never the address the record was fetched at.**
/// An address is chosen by whoever serves the bytes, so comparing one made two honest readers of the
/// same record disagree — and, on the epoch side, made one signed record at two addresses read as two.
#[napi(js_name = "identityRecordId")]
pub fn identity_record_id(env: Env, record: JsUnknown) -> Result<String> {
    let record: engine::EngineIdentityRecord = env.from_js_value(record)?;
    engine::verified_record_id(&record).map_err(to_napi)
}

/// The branch id of one epoch bundle — the name every call that speaks *about* a record takes: which
/// rival to vote for, whether a root is held, which branch to forget (D64).
///
/// ⚡ Computed here from a bundle the caller already holds, so two callers with one signed record get
/// one answer. ⓘ A chain's *predecessor* needs no call: it is `channelHead().branchId`.
#[napi(js_name = "branchId")]
pub fn branch_id(env: Env, bundle: JsUnknown) -> Result<String> {
    let bundle: engine::EngineBundle = env.from_js_value(bundle)?;
    engine::branch_id(&bundle).map_err(to_napi)
}

/// Verify that `next` is the identity `previous` handed over to. Returns `next`'s fingerprints; throws
/// if either record is invalid, they are not one account, or the previous identity's own key did not
/// attest to exactly this succession.
///
/// ⚠⚠ **Use this, never four checks of your own.** A single record cannot prove a succession: anyone
/// can sign a valid rotation proof with their own key and write somebody else's fingerprint beside it.
/// Only the previous record carries the keys that fingerprint is computed from.
#[napi(js_name = "verifyIdentitySuccessor")]
pub fn verify_identity_successor(
    env: Env,
    previous: JsUnknown,
    next: JsUnknown,
) -> Result<JsUnknown> {
    let previous: engine::EngineIdentityRecord = env.from_js_value(previous)?;
    let next: engine::EngineIdentityRecord = env.from_js_value(next)?;
    let fingerprints = engine::verify_identity_successor(&previous, &next).map_err(to_napi)?;
    env.to_js_value(&fingerprints)
}

/// Verify a signed epoch bundle: its member set and wrap list hash to the values the header claims,
/// and the provisioner's signature covers that header. Throws if any of it fails.
///
/// ⚠ Cryptography, not authorization — it proves the bundle is intact and that whoever holds
/// `signingPublicKey` produced it. Whether that key belongs to `createdBy`, and whether `createdBy`
/// was entitled to mint this epoch, is the caller's decision against the previous epoch's member set.
#[napi(js_name = "verifyEpochBundle")]
pub fn verify_epoch_bundle(env: Env, bundle: JsUnknown) -> Result<()> {
    let bundle: engine::EngineBundle = env.from_js_value(bundle)?;
    engine::verify_epoch_bundle(&bundle).map_err(to_napi)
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
#[napi(js_name = "inspectEpochTransition")]
pub fn inspect_epoch_transition(
    env: Env,
    previous: JsUnknown,
    next: JsUnknown,
    creator_did: String,
) -> Result<JsUnknown> {
    let previous: engine::EngineBundle = env.from_js_value(previous)?;
    let next: engine::EngineBundle = env.from_js_value(next)?;
    let delta =
        engine::inspect_epoch_transition(&previous, &next, &creator_did).map_err(to_napi)?;
    env.to_js_value(&delta)
}

/// Whether a channel's first epoch is one a chain may start from: minted by the channel's creator,
/// and naming them. Throws otherwise.
#[napi(js_name = "verifyEpochGenesis")]
pub fn verify_epoch_genesis(env: Env, first: JsUnknown, creator_did: String) -> Result<()> {
    let first: engine::EngineBundle = env.from_js_value(first)?;
    engine::verify_epoch_genesis(&first, &creator_did).map_err(to_napi)
}

/// Seal one display field of a channel record (name, description, tags, note) under the
/// channelId-derived key — the `{ iv, ciphertext }` to store on the record.
///
/// ⚠ Metadata privacy, not message secrecy: anyone holding the record can open it.
#[napi(js_name = "sealChannelField")]
pub fn seal_channel_field(env: Env, channel_id: String, plaintext: String) -> Result<JsUnknown> {
    env.to_js_value(&engine::seal_channel_field(&channel_id, &plaintext).map_err(to_napi)?)
}

/// Recover one sealed display field. Fails on a wrong channelId or tampered bytes — to a caller both
/// mean "a channel this record cannot name".
#[napi(js_name = "openChannelField")]
pub fn open_channel_field(env: Env, channel_id: String, field: JsUnknown) -> Result<String> {
    let field: engine::EngineSealedField = env.from_js_value(field)?;
    engine::open_channel_field(&channel_id, &field).map_err(to_napi)
}

/// The per-channel opaque reference derived from the channelId alone (participant-derivable, key-free).
#[napi(js_name = "deriveChannelRef")]
pub fn derive_channel_ref(env: Env, channel: JsUnknown) -> Result<String> {
    let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
    Ok(engine::derive_channel_ref(&channel))
}

/// The opaque per-(channel, invitee) reference (key-free).
#[napi(js_name = "deriveInviteeRef")]
pub fn derive_invitee_ref(env: Env, channel: JsUnknown, invitee_did: String) -> Result<String> {
    let channel: engine::EngineChannelIdentity = env.from_js_value(channel)?;
    Ok(engine::derive_invitee_ref(&channel, &invitee_did))
}

/// Every domain-separating string in the protocol, rendered over fixed inputs: one
/// `{ name, feeds, introducedIn, bytesHex }` per registry row.
///
/// ⚡ Takes nothing and cannot fail. It is the surface a fifth implementation is held to, and the only
/// vector here that is per-string rather than per-operation.
#[napi(js_name = "conformanceCatalog")]
pub fn conformance_catalog(env: Env) -> Result<JsUnknown> {
    env.to_js_value(&engine::conformance_catalog())
}

/// The signing-authority rule this build stamps on what a device signs.
///
/// ⓘ For **reporting** which rule a record was written under, never for choosing one.
#[napi(js_name = "authorityVersion")]
pub fn authority_version() -> u32 {
    engine::AUTHORITY_VERSION as u32
}

/// The whole signing-authority compatibility statement, as
/// `{ declared?, signers, olderReader, thisReader }[]`.
#[napi(js_name = "authorityCompatibility")]
pub fn authority_compatibility(env: Env) -> Result<JsUnknown> {
    env.to_js_value(&engine::authority_compatibility())
}

/// Draw a fresh account under `did`: `{ did, identitySeed, vaultSeed }`.
///
/// ⚠⚠ Both seeds are secrets. `identitySeed` goes to `fromIdentitySeed` and is what this device keeps;
/// the whole value goes to `encodeDna` once, for a person to write down.
#[napi(js_name = "createDna")]
pub fn create_dna(env: Env, did: String) -> Result<JsUnknown> {
    env.to_js_value(&engine::create_dna(&did).map_err(to_napi)?)
}

/// Write the `WISY-KEY-2.` code a person keeps. ⚠⚠ The returned string is the account.
#[napi(js_name = "encodeDna")]
pub fn encode_dna(env: Env, dna: JsUnknown) -> Result<String> {
    let dna: engine::EngineDna = env.from_js_value(dna)?;
    engine::encode_dna(&dna).map_err(to_napi)
}

/// Read a DNA code back. A `WISY-KEY-1` code throws `unsupported protocol version: 1` — it is a real
/// backup in the key model protocol 5 replaced, and there is no migration.
#[napi(js_name = "decodeDna")]
pub fn decode_dna(env: Env, code: String) -> Result<JsUnknown> {
    env.to_js_value(&engine::decode_dna(&code).map_err(to_napi)?)
}

/// As the **proposing** device: stage a device key here and make the request to carry.
///
/// Returns `{ seed, claim }`. ⚠⚠ `seed` is the secret to stage in the host's own store. ⛔ `claim` is
/// shown on a screen and carries no secret; keep the two apart.
///
/// ⓘ Free rather than a method, because the machine calling it has no identity yet.
#[napi(js_name = "beginDeviceEnrollment")]
pub fn begin_device_enrollment(
    env: Env,
    did: String,
    device_id: String,
    now_ms: BigInt,
) -> Result<JsUnknown> {
    env.to_js_value(
        &engine::begin_device_enrollment(&did, &device_id, now_ms.get_u64().1).map_err(to_napi)?,
    )
}

/// As the **proposing** device, once the account has published: check everything and hand back what
/// to install.
///
/// `published` must be the identity record this device read from the account's own server — the one
/// input that did not arrive down the hand-carried path.
///
/// Returns `{ deviceId, keyId, account }`, where `account` is a DNA — the same `{ did, identitySeed,
/// vaultSeed }` `decodeDna` hands back. ⚠⚠ **It is the account**, on the same terms as a restore.
#[napi(js_name = "completeDeviceEnrollment")]
pub fn complete_device_enrollment(
    env: Env,
    staged_seed: Uint8Array,
    claim: JsUnknown,
    grant: JsUnknown,
    published: JsUnknown,
    now_ms: BigInt,
) -> Result<JsUnknown> {
    let claim: engine::EngineEnrollmentClaim = env.from_js_value(claim)?;
    let grant: engine::EngineEnrollmentGrant = env.from_js_value(grant)?;
    let published: engine::EngineIdentityRecord = env.from_js_value(published)?;
    env.to_js_value(
        &engine::complete_device_enrollment(
            staged_seed.as_ref(),
            &claim,
            &grant,
            &published,
            now_ms.get_u64().1,
        )
        .map_err(to_napi)?,
    )
}

/// Verify a Space's genesis record and return the `spaceId` it derives to.
///
/// ⚡⚡ **The whole of what a replica has to satisfy, and it asks nobody anything.** A Space's id is a
/// hash of the bytes its founder signed, so a copy found in a stranger's repository derives the same
/// id as the founder's own — which is what lets a Space outlive the account that made it. A copy that
/// derives a *different* id is a different Space, not a tampered one; one that derives the same id
/// with a broken signature throws.
#[napi(js_name = "verifySpaceGenesis")]
pub fn verify_space_genesis(env: Env, genesis: JsUnknown) -> Result<String> {
    let genesis: engine::EngineSpaceGenesis = env.from_js_value(genesis)?;
    engine::verify_space_genesis(&genesis).map_err(to_napi)
}

/// Verify a Space's display record against its genesis and the policy in force.
///
/// ⓘ The genesis is passed rather than a key list, so a caller cannot assemble the authority wrongly.
/// `policy` is the policy in force or `null`.
///
/// ⚡⚡ **No revision already held is consulted**, so two readers seeing a pair of rival revisions in
/// opposite orders admit the same pair. Which one is *current* is `spaceProfileCurrent`.
/// ⚡⚡ **`succession` is what keeps a name on a Space whose founder moved.** A revision below a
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
/// unreadable line costs the right to write, not the right to be read — see `spaceFounderKey`.
///
/// ⓘ `floor` is what this reader has already proved (`sealSpaceAuthority`), or `null`.
#[napi(js_name = "verifySpaceProfile")]
pub fn verify_space_profile(
    env: Env,
    profile: JsUnknown,
    genesis: JsUnknown,
    policy: JsUnknown,
    succession: JsUnknown,
    identity: JsUnknown,
    floor: JsUnknown,
) -> Result<String> {
    let profile: engine::EngineSpaceProfile = env.from_js_value(profile)?;
    let genesis: engine::EngineSpaceGenesis = env.from_js_value(genesis)?;
    let policy: Option<engine::EngineSpacePolicy> = env.from_js_value(policy)?;
    let succession: Vec<engine::EngineSpaceFounderTransition> = env.from_js_value(succession)?;
    let identity: Vec<engine::EngineIdentityRecord> = env.from_js_value(identity)?;
    let floor: Option<engine::EngineSpaceAuthorityFloor> = env.from_js_value(floor)?;
    engine::verify_space_profile(
        &profile,
        &genesis,
        policy.as_ref(),
        &succession,
        &identity,
        floor.as_ref(),
    )
    .map_err(to_napi)
}

/// Whether a display record is a well-formed profile signed by the key it carries, and which Space it
/// names — with no genesis, no policy and nothing already held consulted.
///
/// ⚡⚡ **What lets an index hold a record it cannot yet place.** A profile can reach a reader before
/// its Space's genesis or before the policy authorising its signer, and refusing it then is permanent:
/// nothing re-offers a record when the thing that would have placed it arrives. ⇒ store on this,
/// decide on `verifySpaceProfile`, every time the record is read.
#[napi(js_name = "verifySpaceProfileRecord")]
pub fn verify_space_profile_record(env: Env, profile: JsUnknown) -> Result<String> {
    let profile: engine::EngineSpaceProfile = env.from_js_value(profile)?;
    engine::verify_space_profile_record(&profile).map_err(to_napi)
}

/// Which of the display records held is current: the highest `seq`, ties by lowest record id.
#[napi(js_name = "spaceProfileCurrent")]
pub fn space_profile_current(env: Env, held: JsUnknown) -> Result<JsUnknown> {
    let held: Vec<engine::EngineSpaceProfile> = env.from_js_value(held)?;
    env.to_js_value(&engine::space_profile_current(&held).map_err(to_napi)?)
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
/// ⓘ Answers the standing, exactly as `verifySpaceProfile` does and for the same reason.
#[napi(js_name = "verifySpacePolicy")]
pub fn verify_space_policy(
    env: Env,
    policy: JsUnknown,
    genesis: JsUnknown,
    held: JsUnknown,
    succession: JsUnknown,
    identity: JsUnknown,
    floor: JsUnknown,
) -> Result<String> {
    let policy: engine::EngineSpacePolicy = env.from_js_value(policy)?;
    let genesis: engine::EngineSpaceGenesis = env.from_js_value(genesis)?;
    let held: Vec<engine::EngineSpacePolicy> = env.from_js_value(held)?;
    let succession: Vec<engine::EngineSpaceFounderTransition> = env.from_js_value(succession)?;
    let identity: Vec<engine::EngineIdentityRecord> = env.from_js_value(identity)?;
    let floor: Option<engine::EngineSpaceAuthorityFloor> = env.from_js_value(floor)?;
    engine::verify_space_policy(
        &policy,
        &genesis,
        &held,
        &succession,
        &identity,
        floor.as_ref(),
    )
    .map_err(to_napi)
}

/// A display revision's own name — how a founder transition names the revision it pinned.
#[napi(js_name = "spaceProfileRef")]
pub fn space_profile_ref(env: Env, profile: JsUnknown) -> Result<String> {
    let profile: engine::EngineSpaceProfile = env.from_js_value(profile)?;
    engine::space_profile_ref(&profile).map_err(to_napi)
}

/// Verify a founder transition as the successor of the one it names, signed by the founder in force.
///
/// ⛔⛔ The signer is compared against the **founder key alone**, never the authority set. A manager
/// who could sign one would be able to hand the Space to themselves.
#[napi(js_name = "verifySpaceFounderTransition")]
pub fn verify_space_founder_transition(
    env: Env,
    transition: JsUnknown,
    genesis: JsUnknown,
    parent: JsUnknown,
    succession: JsUnknown,
    identity: JsUnknown,
) -> Result<()> {
    let transition: engine::EngineSpaceFounderTransition = env.from_js_value(transition)?;
    let genesis: engine::EngineSpaceGenesis = env.from_js_value(genesis)?;
    let parent: Option<engine::EngineSpaceFounderTransition> = env.from_js_value(parent)?;
    let succession: Vec<engine::EngineSpaceFounderTransition> = env.from_js_value(succession)?;
    let identity: Vec<engine::EngineIdentityRecord> = env.from_js_value(identity)?;
    engine::verify_space_founder_transition(
        &transition,
        &genesis,
        parent.as_ref(),
        &succession,
        &identity,
    )
    .map_err(to_napi)
}

/// Whether a record is a well-formed founder transition signed by the key it carries, and which Space
/// it names — with no genesis and no predecessor consulted.
#[napi(js_name = "verifySpaceFounderTransitionRecord")]
pub fn verify_space_founder_transition_record(env: Env, transition: JsUnknown) -> Result<String> {
    let transition: engine::EngineSpaceFounderTransition = env.from_js_value(transition)?;
    engine::verify_space_founder_transition_record(&transition).map_err(to_napi)
}

/// A transition's own id — what the next one names as `prev`, and the rkey it is published at.
#[napi(js_name = "spaceFounderTransitionId")]
pub fn space_founder_transition_id(env: Env, transition: JsUnknown) -> Result<String> {
    let transition: engine::EngineSpaceFounderTransition = env.from_js_value(transition)?;
    engine::space_founder_transition_id(&transition).map_err(to_napi)
}

/// The founder authority in force, as raw key bytes: the genesis key until a transition moves it.
///
/// ⚡⚡ **The one place this is computed.** Assembling it anywhere else authorises a retired key, and
/// the mistake makes no noise — every signature still verifies.
/// ⛔⛔ **`identity` is the founder DID's own identity records, the one continuing nothing first** —
/// what settles a Space somebody has published a rival transition to.
///
/// ⛔⛔ **The *write* half of the split, so it refuses under anything but `current`.** Naming a key here
/// is naming who may sign next, and there is no honest version of that without the account's own proved
/// line. ⓘ Reading a Space does not come through here — `verifySpaceProfile` answers with its standing
/// and keeps answering when this cannot.
#[napi(js_name = "spaceFounderKey")]
pub fn space_founder_key(
    env: Env,
    genesis: JsUnknown,
    held: JsUnknown,
    identity: JsUnknown,
    floor: JsUnknown,
) -> Result<Buffer> {
    let genesis: engine::EngineSpaceGenesis = env.from_js_value(genesis)?;
    let held: Vec<engine::EngineSpaceFounderTransition> = env.from_js_value(held)?;
    let identity: Vec<engine::EngineIdentityRecord> = env.from_js_value(identity)?;
    let floor: Option<engine::EngineSpaceAuthorityFloor> = env.from_js_value(floor)?;
    Ok(
        engine::space_founder_key(&genesis, &held, &identity, floor.as_ref())
            .map_err(to_napi)?
            .into(),
    )
}

/// The succession in force, oldest first, with the standing that says whether it is finished.
///
/// ⚡⚡ **`standing` is part of the answer.** `incomplete` means the account has moved past this
/// Space: the key in force is one it has retired, so what that key wrote stands and it may write
/// nothing more until the missing transition is published.
#[napi(js_name = "spaceFounderChain")]
pub fn space_founder_chain(
    env: Env,
    genesis: JsUnknown,
    held: JsUnknown,
    identity: JsUnknown,
    floor: JsUnknown,
) -> Result<JsUnknown> {
    let genesis: engine::EngineSpaceGenesis = env.from_js_value(genesis)?;
    let held: Vec<engine::EngineSpaceFounderTransition> = env.from_js_value(held)?;
    let identity: Vec<engine::EngineIdentityRecord> = env.from_js_value(identity)?;
    let floor: Option<engine::EngineSpaceAuthorityFloor> = env.from_js_value(floor)?;
    env.to_js_value(
        &engine::space_founder_chain(&genesis, &held, &identity, floor.as_ref())
            .map_err(to_napi)?,
    )
}

/// Fold every floor held for one Space — the device's own and the durable one in the repository —
/// into the one in force.
///
/// ⛔⛔ **Forwards only.** The copies go out of step whenever a device was offline for a transition,
/// and the *older* one is the one an attacker would rather the reader used. Each floor is placed on
/// the founder line the held records derive, and the furthest along decides.
///
/// ⛔ A floor whose key is on no version of that line throws rather than being dropped. Returns
/// `null` when nothing was handed in.
#[napi(js_name = "mergeSpaceAuthorityFloors")]
pub fn merge_space_authority_floors(
    env: Env,
    genesis: JsUnknown,
    policies: JsUnknown,
    succession: JsUnknown,
    identity: JsUnknown,
    floors: JsUnknown,
) -> Result<JsUnknown> {
    let genesis: engine::EngineSpaceGenesis = env.from_js_value(genesis)?;
    let policies: Vec<engine::EngineSpacePolicy> = env.from_js_value(policies)?;
    let succession: Vec<engine::EngineSpaceFounderTransition> = env.from_js_value(succession)?;
    let identity: Vec<engine::EngineIdentityRecord> = env.from_js_value(identity)?;
    let floors: Vec<engine::EngineSpaceAuthorityFloor> = env.from_js_value(floors)?;
    env.to_js_value(
        &engine::merge_space_authority_floors(&genesis, &policies, &succession, &identity, &floors)
            .map_err(to_napi)?,
    )
}

/// Whether an authority record is a well-formed policy signed by the key it carries, and which Space
/// it names — with no genesis and no parent consulted.
///
/// ⚡⚡ **The link that lets a chain be assembled out of order.** A successor routinely arrives before
/// the parent it names, the two having been written into different repositories. Held on this, it
/// authorises nobody until `spacePolicyHead` walks onto it — and the walk re-derives that from the
/// whole set rather than remembering a verdict taken when the record was filed.
#[napi(js_name = "verifySpacePolicyRecord")]
pub fn verify_space_policy_record(env: Env, policy: JsUnknown) -> Result<String> {
    let policy: engine::EngineSpacePolicy = env.from_js_value(policy)?;
    engine::verify_space_policy_record(&policy).map_err(to_napi)
}

/// A policy's own id — what its successor names as `prev`.
///
/// ⚠ A `Buffer` rather than a serialised array, because it goes straight back in as `prev`, and this
/// binding's byte fields cross as typed arrays. Handing back something that has to be converted first
/// is a step a caller can only get wrong.
#[napi(js_name = "spacePolicyId")]
pub fn space_policy_id(env: Env, policy: JsUnknown) -> Result<String> {
    let policy: engine::EngineSpacePolicy = env.from_js_value(policy)?;
    engine::space_policy_id(&policy).map_err(to_napi)
}

/// The policy in force, computed from every policy held for the Space.
///
/// ⚡⚡ **A walk over the set, never a memory of arrival order.** A fork — two authorised keys both
/// answering one parent, which both of them were entitled to do — is settled identically by every
/// reader and by a rebuilt index.
///
/// ⛔⛔ **`succession` pins the walk.** Each founder transition names the head it happened at, and that
/// link becomes a waypoint the walk must pass through — otherwise a retired founding key could fork
/// the chain at a node where it genuinely was authority. ⚠ A waypoint that is not held answers `null`.
///
/// ⚠ **Under a lag the walk is bounded rather than refused.** The head a lagging Space had when it was
/// last placeable is one somebody signed while they held the Space; answering nothing there would take
/// a Space's managers away because its founder changed a key somewhere else.
#[napi(js_name = "spacePolicyHead")]
pub fn space_policy_head(
    env: Env,
    genesis: JsUnknown,
    held: JsUnknown,
    succession: JsUnknown,
    identity: JsUnknown,
    floor: JsUnknown,
) -> Result<JsUnknown> {
    let genesis: engine::EngineSpaceGenesis = env.from_js_value(genesis)?;
    let held: Vec<engine::EngineSpacePolicy> = env.from_js_value(held)?;
    let succession: Vec<engine::EngineSpaceFounderTransition> = env.from_js_value(succession)?;
    let identity: Vec<engine::EngineIdentityRecord> = env.from_js_value(identity)?;
    let floor: Option<engine::EngineSpaceAuthorityFloor> = env.from_js_value(floor)?;
    env.to_js_value(
        &engine::space_policy_head(&genesis, &held, &succession, &identity, floor.as_ref())
            .map_err(to_napi)?,
    )
}
