//! The names a channel is known by, and the display fields it seals under them.
//!
//! ⚠ **Metadata privacy, not message secrecy.** A sealed display field keeps a channel's name out of
//! an index, a log or a relay — anybody holding the record can open it, and the honest sentence is
//! that a name is not a privacy boundary.

use super::*;

impl Engine {
    // --- metadata-privacy references --------------------------------------

    /// The per-epoch opaque channel pseudonym ("channelTag") for a held epoch. Members-only: rotates
    /// each epoch, and only a holder of the epoch key can compute it. Errors if the key is not held.
    pub fn channel_tag(&self, channel: &EngineChannelIdentity, epoch_id: &str) -> Result<String> {
        let key = self.epoch_key(channel, epoch_id)?;
        Ok(derive_channel_tag(key.as_slice(), &channel_of(channel)))
    }

    /// Every branch of one channel this engine can read, and the two names its messages travel under.
    ///
    /// ⚡⚡ **Read-only, derived, and it hands nothing back that could be handed in.** A route is
    /// computed from a root this engine holds; there is no call anywhere that accepts a tag or a
    /// branch id and seals or opens under it. What this closes is a hole on the *host's* side: an
    /// index is asked by `channelTag`, and a host could only obtain one by naming an `epochId` —
    /// which two rivals share, so [`Engine::channel_tag`] refuses at precisely the height where a
    /// second branch exists to be asked about.
    ///
    /// ⚠⚠ **A branch nothing has been sent on is listed like any other**, which is the requirement
    /// that makes this a routing call rather than a report on traffic: a member's own history on a
    /// branch they never wrote to is still theirs to find.
    ///
    /// ⓘ Pending roots are skipped — a root minted and not yet read back has no record, so it has no
    /// branch id and nothing to file under. Ordering is the key store's: by slot, so by branch id.
    pub fn readable_branch_routes(
        &self,
        channel: &EngineChannelIdentity,
    ) -> Vec<EngineBranchRoute> {
        self.epoch_keys
            .iter()
            .filter(|((c, _), _)| c == channel)
            .filter_map(|(_, held)| {
                let branch = held.branch.as_ref()?;
                // ⓘ The bundle is looked up rather than copied onto the held root: `epochId` and the
                // height are the record's, and one copy of a fact is one answer to it.
                let record = self
                    .channels
                    .get(channel)?
                    .branches
                    .get(&branch.branch_id)?;
                Some(EngineBranchRoute {
                    branch_id: branch.branch_id.clone(),
                    epoch_id: record.bundle.epoch_id.clone(),
                    epoch_number: record.bundle.epoch_number,
                    channel_tag: derive_channel_tag(held.root.as_slice(), &channel_of(channel)),
                    branch_tag: branch.tag.clone(),
                })
            })
            .collect()
    }

    /// Encrypt the channel reference under a held epoch key → opaque blob for a public record.
    pub fn encrypt_epoch_ref(
        &self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        reference: &EngineEpochRef,
    ) -> Result<EngineEncryptedRef> {
        let key = self.epoch_key(channel, epoch_id)?;
        let env = wire::encrypt_epoch_ref(key, &to_epoch_ref(reference))?;
        Ok(EngineEncryptedRef {
            iv: env.iv.to_vec(),
            ciphertext: env.ciphertext,
        })
    }

    /// Recover a channel reference from a held epoch key. Errors if the key is not held or the blob is
    /// malformed / not for this epoch.
    pub fn decrypt_epoch_ref(
        &self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        env: &EngineEncryptedRef,
    ) -> Result<EngineEpochRef> {
        let key = self.epoch_key(channel, epoch_id)?;
        let iv = to_array::<NONCE_LEN>(&env.iv, "epoch-ref iv must be 12 bytes")?;
        let reference = wire::decrypt_epoch_ref(
            key,
            &EpochRefEnvelope {
                iv,
                ciphertext: env.ciphertext.clone(),
            },
        )?;
        Ok(from_epoch_ref(reference))
    }
}
/// The engine's owned channel identity as the protocol's borrowed one.
pub(super) fn channel_of(channel: &EngineChannelIdentity) -> ChannelIdentity<'_> {
    ChannelIdentity::new(&channel.founded_by, &channel.channel_id)
}

/// The per-channel opaque reference, derivable by anyone who knows the channel — no key needed.
///
/// ⚠ Takes the founder as well as the rkey (D10). This is a **global address**: membership records
/// and epoch copies are filed under it, so two channels sharing one meant a joiner of a same-rkey
/// decoy overwrote your real membership record and your own copies of your real epochs.
pub fn derive_channel_ref(channel: &EngineChannelIdentity) -> String {
    refs::derive_channel_ref(&channel_of(channel))
}

/// The opaque per-(channel, invitee) reference, keeping the invitation graph closed. Key-free.
pub fn derive_invitee_ref(channel: &EngineChannelIdentity, invitee_did: &str) -> String {
    refs::derive_invitee_ref(&channel_of(channel), invitee_did)
}

/// Seal one display field of a channel record — its name, description, tags or note.
///
/// Keyed on the `channel_id` alone (the record's own rkey), so every participant can open it and a
/// later joiner is not locked out by forward secrecy. Each field is sealed separately.
///
/// ⚠ This is metadata privacy, **not** message secrecy: it keeps the field out of an index, a log or
/// a relay, and anyone holding the record can open it. See [`wisy_protocol::sealing`].
pub fn seal_channel_field(channel_id: &str, plaintext: &str) -> Result<EngineSealedField> {
    let sealed = sealing::seal_channel_field(channel_id, plaintext)?;
    Ok(EngineSealedField {
        iv: b64(&sealed.iv),
        ciphertext: b64(&sealed.ciphertext),
        // ⓘ Absent, and it is not an omission: this field is keyed on the channel id, so no account
        // key opens it and there is no version to name. `open_channel_field` never reads the number.
        key_version: None,
    })
}

/// Recover one sealed display field. Needs only the `channel_id`.
///
/// Fails on a wrong channelId, tampered bytes, or a malformed envelope — all of which mean the same
/// thing to a caller: this record belongs to a channel it cannot name. Show the reader that honestly
/// rather than a blank.
pub fn open_channel_field(channel_id: &str, field: &EngineSealedField) -> Result<String> {
    let iv = b64_decode(&field.iv).map_err(EngineError::from)?;
    let ciphertext = b64_decode(&field.ciphertext).map_err(EngineError::from)?;
    let sealed = sealing::SealedField {
        iv: to_array::<12>(&iv, "sealed field iv must be 12 bytes")?,
        ciphertext,
    };
    Ok(sealing::open_channel_field(channel_id, &sealed)?)
}
