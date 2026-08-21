//! The **writing** half of admission: creating a gate, issuing a capability, spending it.
//!
//! ⚠⚠ **Everything here already existed — in the test suite.** The reading half landed across D32.1a
//! through D32.4 and every one of its rules was asserted against exhibits a *test helper* assembled.
//! That is precisely the arrangement this project's standing rule forbids: **the invariants live in
//! `wisy-engine`, never in four clients.** A web client, a phone and a terminal each writing their own
//! capability transcript is three chances to disagree about what the document *is*, in the one
//! structure whose whole job is to be checked against somebody else's copy.
//!
//! ⚡⚡ **And without it the gate was verify-only.** The engine could refuse a bad admission and could
//! not produce a good one, so *"passing a gate is unsealing a seed and signing an `admit`"* — D32.1a's
//! own sentence — was a paragraph no code performed.
//!
//! **What crosses the boundary, and what never does.**
//!
//! - ⛔⛔ **No epoch root, in either direction, in any call here.** That is not an accident of these
//!   four signatures; it is the difference between this and the v4 gate, which handed one over.
//! - ⛔ **The gate's signing seed does not cross either.** [`issue_gate_capability`] takes the sealed
//!   envelope and the secret and returns a *signature* — an unseal that returned the seed would put a
//!   standing, member-recordless admission authority on the caller's heap, which is exactly the price
//!   the owner refused D32.1's gate half over.
//! - ⚡ **A caller states no derived value.** `capabilityId`, `previousBranchId`, `epochNumber`,
//!   `nextMemberSetHash`, the issuer and its fingerprint are all computed from the record the caller
//!   is already holding. ⓘ A field a caller fills is a field two clients fill differently.

use super::*;
use wisy_crypto::random;
use wisy_crypto::sign::{Ed25519KeyPair, KEY_LEN as SIGN_SEED_LEN};
use wisy_protocol::capability::{
    capability_id, capability_signing_transcript, redemption_signing_transcript,
    CAPABILITY_VERSION, REDEMPTION_VERSION,
};
use wisy_protocol::passphrase::{self, PassphraseEnvelope};

use crate::types::{EngineCreatedGate, EngineSealedGateSeed, EngineSignedCapability};

/// Create a channel gate: mint a random Ed25519 signing seed, seal it under the code or answer, and
/// return the verify key the policy will carry.
///
/// ⚡⚡ **Random, and not derived from the secret** — the one reason that holds. The grind costs an
/// attacker the same either way, so this buys no strength against guessing; what it buys is that the
/// password and the authority are **separate things**, which makes changing the answer a re-seal of
/// the same gate rather than a rotation that invalidates every capability already issued.
///
/// ⚠ `kind` is `epoch-code` or `question`, and it is product copy: how long the secret was meant to
/// live, never a verifier rule. ⓘ A code gate must be *generated entropy*; a question gate is a
/// password and is to be described as one.
pub fn create_gate(kind: &str, secret: &str) -> Result<EngineCreatedGate> {
    // ⓘ Refused here rather than at the first mint, so a gate is never created with a kind that will
    // make the policy carrying it unreadable.
    match kind {
        "epoch-code" | "question" => {}
        _ => return Err(EngineError::Invalid("unknown gate kind")),
    }
    let mut seed = Zeroizing::new([0u8; SIGN_SEED_LEN]);
    random::fill(seed.as_mut())?;
    let verify_key = Ed25519KeyPair::from_seed(&seed).public_bytes();
    let sealed = passphrase::wrap_with_passphrase(seed.as_ref(), secret)?;

    Ok(EngineCreatedGate {
        gate: EngineGate {
            kind: kind.to_string(),
            verify_key: b64(&verify_key),
            // ⓘ A gate created out here is never a rotating one: its envelopes are keyed on an epoch
            // root, and this function has no epoch. See [`Engine::provision_epoch`], which mints the
            // rotating kind where the root exists.
            secrets: None,
        },
        sealed_seed: from_envelope(sealed),
    })
}

/// Issue a capability under a channel's gate: open the sealed seed with the secret, sign one `admit`
/// for one named joiner, and drop the seed.
///
/// ⚡ **No [`Engine`], because a gate is a key and not a person.** Whoever holds the code can issue,
/// member or not — which is what a gate *is*, and why the ability to revoke it is rotation and why
/// removing somebody from a gated channel means rotating the gate.
///
/// ⚠⚠ **The window is the caller's only discretion, and `notAfter` is the enforceable half.** Whether
/// a code was *used* is knowable by nobody without the consensus this protocol refuses ⇒ a one-time
/// code is a gate the channel drops at its next mint, plus a short `notAfter`.
///
/// ⓘ `previous` is the record the issuer is looking at: it supplies the gate's published verify key
/// and the admission arithmetic, both from a **signed** policy, rather than three parameters an issuer
/// could get wrong. It binds **no height** — a capability survives a delay and a rebase, and dies at a
/// rotation of the gate.
///
/// ⚠⚠ **`channel` is separate because a bundle does not name its channel's founder.** A `channelId` is
/// an rkey, unique only inside one repository, and the founder half is what a walker took from the
/// creator's own repository (D10) — so it is stated by the party that established it, never inferred
/// from a record that could have been written by anyone.
/// ⚡⚡ **A rotating gate carries its own envelope and its own window, and both win** (D32.1j). The
/// sealed seed of a code gate is on the **epoch record**, where a joiner who holds nothing else can
/// reach it — so `sealed` is what a question gate still needs and nothing else supplies it. And the
/// window is the tighter of what the caller asked for and what the gate publishes, which is how
/// `notAfter` stops being a number the code-holder writes for themselves: on this door the issuer *is*
/// the holder.
pub fn issue_gate_capability(
    channel: &EngineChannelIdentity,
    previous: &EngineBundle,
    sealed: Option<&EngineSealedGateSeed>,
    secret: &str,
    joiner_did: &str,
    not_before: u64,
    not_after: u64,
) -> Result<EngineSignedCapability> {
    // ⛔ Before the envelope is opened. A window this protocol cannot carry is a caller's mistake, and
    // answering it after unsealing would have put the gate's seed on the heap to sign nothing.
    representable(not_before, not_after)?;
    same_channel(channel, previous)?;
    let gate = previous
        .policy
        .gate
        .as_ref()
        .ok_or(EngineError::Invalid("this channel has no gate"))?;
    let published = gate.secrets.as_ref();
    let envelope = published
        .map(|s| &s.sealed_seed)
        .or(sealed)
        .ok_or(EngineError::Invalid(
            "this gate publishes no sealed seed and none was supplied",
        ))?;
    let not_after = published.map_or(not_after, |s| not_after.min(s.not_after));
    let raw = passphrase::unwrap_with_passphrase(&to_envelope(envelope), secret)?;
    let seed: [u8; SIGN_SEED_LEN] = to_array(&raw, "a 32-byte gate seed")?;
    let pair = Ed25519KeyPair::from_seed(&seed);

    // ⛔ The seed is checked against the **published** verify key before it signs anything. Otherwise a
    // wrong-but-well-formed envelope produces a capability nobody can verify, and the person who typed
    // the secret finds out at the far end of somebody else's join.
    if b64(&pair.public_bytes()) != gate.verify_key {
        return Err(EngineError::Invalid(
            "this seed is not the gate this channel publishes",
        ));
    }

    let capability = EngineAdmitCapability {
        v: CAPABILITY_VERSION,
        founded_by: channel.founded_by.clone(),
        channel_id: channel.channel_id.clone(),
        joiner_did: joiner_did.to_string(),
        mode: "gate".into(),
        // ⚡ A gate **is** a key, so it names itself. And `issuerSigningFp` is empty *and checked
        // empty* on the reading side: a field a verifier skips for one mode is a field a forger fills.
        issuer: gate.verify_key.clone(),
        issuer_signing_fp: String::new(),
        rules_version: previous.policy.rules_version,
        not_before,
        not_after,
        // ⓘ Never declared, whatever kind of session opened the gate: the signer here is the gate's
        // own key, which belongs to no identity record and delegates from nothing.
        authority_version: None,
    };
    sign_with(Signer::Identity(&pair), capability)
}

/// Why this capability could not be carried into an epoch minted on `previous` at `at` — or `None`
/// when nothing about the capability itself stands in the way.
///
/// ⚡⚡ **The question is *which of the invitations in hand is worth spending*, and this answers the
/// whole of it.** A joiner can be holding several: one from a member who has since lost `mayAdmit`,
/// one from a build that wrote no capability at all, one that expired, and one that works. Picking
/// the first found makes a dud shadow a good one — and the person is then told they were invited,
/// mints an epoch the channel refuses, and learns nothing about why. ⇒ the caller asks this of each
/// and spends one it is not told a reason about.
///
/// ⛔⛔ **It is not an acceptance verdict, and no caller may treat it as one.** It sees no redemption,
/// no predecessor branch id, no height and no resulting membership — because none of those exists yet
/// at the moment the question is asked. [`Engine::accept_epoch`] is the whole verdict, it is applied
/// by **every** reader afterwards, and an epoch minted on a capability this call liked is refused by
/// all of them if anything else about the mint is wrong. ⓘ This is why the name says *refusal* rather
/// than *valid*: what it produces is a reason to look elsewhere, never a licence.
///
/// ⚡ **Nothing here is a second copy of the rule.** The capability's own obligations are
/// [`transition::capability_stands`] — the same function [`transition::verify_epoch_transition`]
/// applies to a minted epoch — and the signature is [`verify_capability`]. What this adds is
/// composition: the predecessor is verified before it is believed, and the key the signature is
/// checked under is derived rather than stated.
///
/// ⚠⚠ **`issuer` is an identity record, not a fingerprint.** A caller that could state the
/// fingerprint could state one belonging to a key it holds, with every other check still passing —
/// the same reason `acceptEpoch` takes resolved records and derives what it compares. Absent is
/// honest and is a refusal, not a pass: for an invite it means the issuer's keys could not be read,
/// which is *not knowing* and is exactly the state that must not read as *fine*. ⓘ Ignored for a gate
/// capability, where the issuer **is** a key the predecessor's signed policy already publishes.
pub fn capability_refusal(
    channel: &EngineChannelIdentity,
    previous: &EngineBundle,
    signed: &EngineSignedCapability,
    issuer: Option<&EngineIdentityRecord>,
    at: u64,
) -> Result<Option<String>> {
    // ⛔ Before anything is read out of it. A predecessor whose own signature does not hold is not a
    // set of rules to weigh a document against, and answering from one would be this call inventing a
    // channel's policy out of bytes anybody could have written.
    verify_epoch_bundle(previous)?;
    same_channel(channel, previous)?;

    let policy = to_policy(&previous.policy)?;
    if let Err(refusal) = transition::the_door_is_a_door(&policy) {
        return Ok(Some(refusal.reason().to_string()));
    }

    let cap = to_capability(&signed.capability)?;
    let signature = to_array::<64>(&signed.signature, "a signature is 64 bytes")?;

    // Every key the issuer may currently act with, established here from the record rather than
    // accepted as a claim: the identity signing key and each live device key
    // ([`wisy_protocol::delegation`]). ⓘ Empty for a gate, where the mode's own branch reads the key
    // out of the signed policy.
    //
    // ⚠ Judged at `at` — the instant the epoch carrying this capability would bear — and not at the
    // reader's own clock, so this answers the same question the far end will answer.
    let resolved: Vec<[u8; 32]> = match (cap.mode, issuer) {
        (AdmitMode::Invite, Some(record)) if record.did == cap.issuer => {
            match (
                verify_identity_record(record),
                to_device_packages(&record.device_keys),
            ) {
                (Ok(_), Ok(packages)) => {
                    let signing =
                        to_array::<32>(&record.signing_public, "a signing key is 32 bytes")?;
                    delegation::acting_keys(&signing, &packages, at)
                }
                _ => Vec::new(),
            }
        }
        _ => Vec::new(),
    };
    let resolved_fps: Vec<String> = resolved.iter().map(signing_fingerprint).collect();

    let before: BTreeMap<String, Role> = entries_of(previous)
        .into_iter()
        .map(|e| (e.did, e.role))
        .collect();
    if let Err(refusal) = transition::capability_stands(
        &transition::Standing {
            policy: &policy,
            creator_did: &channel.founded_by,
            channel_id: &previous.channel_id,
            before: &before,
            at,
            issuer_acting_fps: (cap.mode == AdmitMode::Invite && !resolved_fps.is_empty())
                .then_some(resolved_fps.as_slice()),
        },
        &cap,
    ) {
        return Ok(Some(refusal.reason().to_string()));
    }

    // ⚡⚡ **And then the bytes.** Everything above establishes *whose key this had to be signed under*;
    // this establishes that it was. Split for the reason the transition rule is split from its caller:
    // all of them, or none of them means anything. ⓘ Unreachable-by-construction arms rather than an
    // `unwrap`: the branch above refuses an invite whose issuer went unresolved.
    let keys: Vec<[u8; 32]> = match cap.mode {
        AdmitMode::Gate => {
            let published = policy
                .gate
                .as_ref()
                .map(|g| g.verify_key.as_str())
                .unwrap_or_default();
            match b64_decode(published)
                .ok()
                .and_then(|raw| to_array::<32>(&raw, "").ok())
            {
                Some(key) => vec![key],
                None => return Ok(Some("this channel publishes no gate key".into())),
            }
        }
        AdmitMode::Invite if resolved.is_empty() => {
            return Ok(Some("the issuer's keys could not be read".into()))
        }
        AdmitMode::Invite => resolved,
    };
    if !keys
        .iter()
        .any(|k| verify_capability(k, &cap, &signature).is_ok())
    {
        return Ok(Some(
            "this permission is not signed by the authority it names".into(),
        ));
    }
    Ok(None)
}

impl Engine {
    /// Issue a capability as an inviting member, under this engine's **own** identity signing key.
    ///
    /// ⚡⚡ **The issuer is not a parameter.** It is this engine's DID and this engine's current signing
    /// fingerprint, because a caller that could name an issuer could name one whose key it does not
    /// hold — producing a capability that fails at the far end, or, with the fingerprint of a key it
    /// *does* hold, a claim about who may invite (D32.1f's boundary, from the writing side).
    ///
    /// ⚠ A capability dies at a rotation of this key and survives a rebase and a delay. That is the
    /// designed asymmetry: the fingerprint names **which key**, so a stolen retired one issues nothing
    /// and an honest device change breaks nothing.
    pub fn issue_invite_capability(
        &self,
        channel: &EngineChannelIdentity,
        previous: &EngineBundle,
        joiner_did: &str,
        not_before: u64,
        not_after: u64,
    ) -> Result<EngineSignedCapability> {
        representable(not_before, not_after)?;
        same_channel(channel, previous)?;
        let capability = EngineAdmitCapability {
            v: CAPABILITY_VERSION,
            founded_by: channel.founded_by.clone(),
            channel_id: channel.channel_id.clone(),
            joiner_did: joiner_did.to_string(),
            mode: "invite".into(),
            issuer: self.did.clone(),
            // ⚡ The key that is about to sign, which on a device is the **device's** — and a reader
            // accepts it because the identity signed the package naming it
            // ([`wisy_protocol::delegation`]). Naming the account's key here while a device key made
            // the signature would produce a capability nobody can verify.
            issuer_signing_fp: signing_fingerprint(&self.acting_public()),
            rules_version: previous.policy.rules_version,
            not_before,
            not_after,
            authority_version: self.declared_authority(),
        };
        sign_with(self.acting(), capability)
    }

    /// Spend a capability: build the redemption for exactly one transition and sign it with this
    /// engine's own key.
    ///
    /// ⚡⚡ **The joiner signs their own arrival, and this call enforces that by being unable to do
    /// otherwise** — it signs with the identity it *is*, so a capability naming somebody else is
    /// refused here rather than accepted and rejected by every reader afterwards.
    ///
    /// ⚡ **`members` is the same list that goes to `provision_epoch`**, and the resulting member-set
    /// hash is computed from it here. A caller passing a hash would be stating the one field that
    /// stops a valid redemption from being carried inside a mint that *also removes somebody* — two
    /// hand-computed copies of one value, in the field written to catch a mismatch.
    pub fn redeem_capability(
        &self,
        signed: &EngineSignedCapability,
        previous: &EngineBundle,
        members: &[EngineMember],
    ) -> Result<EngineAdmission> {
        if signed.capability.joiner_did != self.did {
            return Err(EngineError::Invalid(
                "a redemption is signed by the joiner the capability names",
            ));
        }
        let descriptors: Vec<MemberSetEntry> = members
            .iter()
            .map(|m| MemberSetEntry {
                did: m.did.clone(),
                role: role_of(m.is_operator),
            })
            .collect();
        let (_, next_member_set_hash) = compute_member_set(&descriptors);

        let redemption = EngineRedemption {
            v: REDEMPTION_VERSION,
            founded_by: signed.capability.founded_by.clone(),
            channel_id: signed.capability.channel_id.clone(),
            joiner_did: self.did.clone(),
            // ⓘ Derived from the capability's own transcript, never carried: this is the value that
            // makes *which capability* a question about bytes rather than about a chosen name (D64).
            capability_id: capability_id(&to_capability(&signed.capability)?),
            previous_branch_id: branch_id(previous)?,
            epoch_number: previous.epoch_number + 1,
            next_member_set_hash,
            authority_version: self.declared_authority(),
        };
        let signature = self
            .acting()
            .sign(&redemption_signing_transcript(&to_redemption(&redemption)))
            .to_vec();

        Ok(EngineAdmission {
            capability: signed.capability.clone(),
            capability_signature: signed.signature.clone(),
            redemption,
            redemption_signature: signature,
        })
    }
}

/// Both ends of an admission window have to be instants this protocol carries.
///
/// ⛔⛔ **Refused at the source, and not only where a reader would meet it.** `notAfter: u64::MAX` is
/// how *this never expires* gets written, and it is a capability that cannot be serialised to a
/// browser: above 2⁵³ a JavaScript number stops being exact, so the document dies at the boundary
/// rather than at a rule. ⇒ the engine will not mint one, and a reader refuses one by name — the same
/// shape as a gate's kind, which is checked at creation rather than at the first mint.
///
/// ⚡ The engine's own message, not the acceptance rule's: here the fault is a caller's argument and
/// there it is a document somebody published, and a refusal that reads the same in both places is one
/// nobody can act on.
///
/// ⓘ The bound itself is [`wisy_protocol::instant`]'s and is not restated here — this is the sentence,
/// not the rule.
fn representable(not_before: u64, not_after: u64) -> Result<()> {
    const REFUSAL: &str = "an admission window must name instants this protocol can carry";
    writes_a_readable_instant(not_before, REFUSAL)?;
    writes_a_readable_instant(not_after, REFUSAL)
}

/// The record an issuer is reading and the channel it says it is in have to be the same channel.
///
/// ⓘ Cheap, and it catches the one mistake this shape makes possible: an issuer holding two channels'
/// records and pairing one with the other's identity would sign a capability redeemable in neither.
fn same_channel(channel: &EngineChannelIdentity, previous: &EngineBundle) -> Result<()> {
    if channel.channel_id != previous.channel_id {
        return Err(EngineError::Invalid(
            "this record is not from the channel named",
        ));
    }
    Ok(())
}

/// Sign a capability over the same borrowed view every verifier reads it through.
///
/// ⓘ Takes a [`Signer`] rather than a key pair, because the three things that sign a capability are
/// three different kinds of key: the account's identity key, an endorsed device's, and a gate seed
/// standing in for a key the channel publishes.
fn sign_with(
    signer: Signer<'_>,
    capability: EngineAdmitCapability,
) -> Result<EngineSignedCapability> {
    let signature = signer
        .sign(&capability_signing_transcript(&to_capability(&capability)?))
        .to_vec();
    Ok(EngineSignedCapability {
        capability,
        signature,
    })
}

pub(super) fn to_envelope(s: &EngineSealedGateSeed) -> PassphraseEnvelope {
    PassphraseEnvelope {
        salt: s.salt.clone(),
        iv: s.iv.clone(),
        ciphertext: s.ciphertext.clone(),
    }
}

pub(super) fn from_envelope(e: PassphraseEnvelope) -> EngineSealedGateSeed {
    EngineSealedGateSeed {
        salt: e.salt,
        iv: e.iv,
        ciphertext: e.ciphertext,
    }
}
