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
    capability_id, sign_capability, sign_redemption, CAPABILITY_VERSION, REDEMPTION_VERSION,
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
pub fn issue_gate_capability(
    channel: &EngineChannelIdentity,
    previous: &EngineBundle,
    sealed: &EngineSealedGateSeed,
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
    let raw = passphrase::unwrap_with_passphrase(&to_envelope(sealed), secret)?;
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
    };
    sign_with(&pair, capability)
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
            issuer_signing_fp: signing_fingerprint(&self.identity.signing_public()),
            rules_version: previous.policy.rules_version,
            not_before,
            not_after,
        };
        sign_with(self.identity.signing(), capability)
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
        };
        let signature =
            sign_redemption(self.identity.signing(), &to_redemption(&redemption)).to_vec();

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
fn sign_with(
    key: &Ed25519KeyPair,
    capability: EngineAdmitCapability,
) -> Result<EngineSignedCapability> {
    let signature = sign_capability(key, &to_capability(&capability)?).to_vec();
    Ok(EngineSignedCapability {
        capability,
        signature,
    })
}

fn to_envelope(s: &EngineSealedGateSeed) -> PassphraseEnvelope {
    PassphraseEnvelope {
        salt: s.salt.clone(),
        iv: s.iv.clone(),
        ciphertext: s.ciphertext.clone(),
    }
}

fn from_envelope(e: PassphraseEnvelope) -> EngineSealedGateSeed {
    EngineSealedGateSeed {
        salt: e.salt,
        iv: e.iv,
        ciphertext: e.ciphertext,
    }
}
