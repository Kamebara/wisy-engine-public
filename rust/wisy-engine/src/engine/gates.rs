//! The two admission gates: a one-time code, and a question whose answer unwraps a stable ECDH
//! pseudo-member.
//!
//! ⛔ **Redeeming proves the secret and never the key.** A gate envelope names an `epoch_id` nothing
//! signed, so a recovered root is held only once that epoch has been *accepted* — the epoch's own
//! signed commitment is what vouches for it. ⓘ An ordering rather than a parked candidate.

use super::*;

impl Engine {
    // --- admission gates ---------------------------------------------------

    /// Provisioner side: wrap a held epoch key under a one-time code (an epoch-code gate). The wrap uses
    /// PBKDF2, so the low-entropy code stays costly to guess offline. Errors if the key is not held.
    pub fn build_epoch_code_gate(
        &self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        code: &str,
    ) -> Result<EnginePassphraseEnvelope> {
        let key = self.epoch_key(channel, epoch_id)?;
        Ok(to_engine_env(admission::build_epoch_code_gate(key, code)?))
    }

    /// Joiner side: recover an epoch key from an epoch-code gate and hold it — **once that epoch has
    /// been accepted**, whose own signed commitment is what vouches for the key. A wrong code fails
    /// closed, and so does an epoch that is not this channel's accepted head.
    ///
    /// ⚡⚡ Redeeming proves the code and never the key: the envelope names an `epoch_id` nothing
    /// signed. See [`Engine::hold_redeemed`] for why the answer is an ordering rather than a parked
    /// candidate.
    pub fn redeem_epoch_code_gate(
        &mut self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        env: &EnginePassphraseEnvelope,
        code: &str,
    ) -> Result<()> {
        let key = admission::redeem_epoch_code_gate(&from_engine_env(env), code)?;
        self.hold_redeemed(channel, epoch_id, key)
    }

    /// Provisioner side: ECDH-wrap a held epoch key for a channel's question-gate public key (needs no
    /// answer). Rides the epoch upload so rotation keeps the gate live. Errors if the key is not held.
    pub fn wrap_epoch_for_gate(
        &self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        gate_public: &[u8],
    ) -> Result<EngineGateEnvelope> {
        let key = self.epoch_key(channel, epoch_id)?;
        let env = admission::wrap_epoch_for_gate(key, gate_public, &channel_of(channel), epoch_id)?;
        Ok(EngineGateEnvelope {
            ephemeral_public: env.ephemeral_public.to_vec(),
            iv: env.iv.to_vec(),
            ciphertext: env.ciphertext,
        })
    }

    /// Joiner side: recover the gate private key with the answer, ECDH-unwrap the epoch key, and hold
    /// it — **once that epoch has been accepted**, exactly as [`Engine::redeem_epoch_code_gate`]
    /// describes. A wrong answer or a mismatched channel/epoch context fails closed.
    pub fn redeem_question_gate(
        &mut self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        env: &EngineGateEnvelope,
        wrapped_private: &EnginePassphraseEnvelope,
        answer: &str,
    ) -> Result<()> {
        let gate = admission::recover_gate_private(&from_engine_env(wrapped_private), answer)?;
        let gate_env = admission::GateEnvelope {
            ephemeral_public: to_array::<65>(
                &env.ephemeral_public,
                "gate ephemeral public must be 65 bytes",
            )?,
            iv: to_array::<NONCE_LEN>(&env.iv, "gate iv must be 12 bytes")?,
            ciphertext: env.ciphertext.clone(),
        };
        let key =
            admission::unwrap_epoch_with_gate(&gate_env, &gate, &channel_of(channel), epoch_id)?;
        self.hold_redeemed(channel, epoch_id, key)
    }
}

/// Mint a fresh question-gate: a stable ECDH pseudo-member for a channel whose private key is wrapped
/// under the human answer. The raw private key is generated, wrapped, and dropped — never returned. The
/// provisioner publishes [`EngineQuestionGate::gate_public`] on the channel record and wraps each epoch
/// for it with [`Engine::wrap_epoch_for_gate`]; a joiner redeems with [`Engine::redeem_question_gate`].
pub fn create_question_gate(answer: &str) -> Result<EngineQuestionGate> {
    let gate = admission::generate_gate_keypair()?;
    let wrapped_private = admission::wrap_gate_private(&gate, answer)?;
    Ok(EngineQuestionGate {
        gate_public: gate.public_raw().to_vec(),
        wrapped_private: to_engine_env(wrapped_private),
    })
}
