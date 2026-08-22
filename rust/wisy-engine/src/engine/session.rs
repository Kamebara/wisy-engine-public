//! What this engine has established about a channel, and how it survives a restart.
//!
//! ⚠⚠ **A checkpoint restores the decision and never the key** — the acceptance state is sealed to the
//! identity, and the root comes back by opening the head's own wrap.

use super::*;

impl Engine {
    // --- channel acceptance state ------------------------------------------

    /// Where one channel's accepted chain currently ends, if this engine has accepted any of it.
    pub fn channel_head(&self, channel: &EngineChannelIdentity) -> Option<EngineChannelHead> {
        self.channels
            .get(channel)
            .map(|state| head_of(channel, state))
    }

    /// Seal one channel's acceptance state to this account, for reload after a restart.
    ///
    /// ⚡ The alternative is re-walking the chain from genesis, which stays correct and stays
    /// available; this is the honest shortcut. The seal is the account key's
    /// ([`wisy_protocol::checkpoint`]): another account cannot load it and an altered byte fails
    /// closed. ⚠ It is authenticated, never fresh — see that module for what replaying an old one can
    /// and cannot do.
    ///
    /// ⚠⚠ **A revoke invalidates every checkpoint this account holds, and that is correct rather than
    /// a cost worth avoiding.** The account key moves, so bytes sealed under the old version no longer
    /// open — on *every* device, including the ones that stayed. What they lose is the shortcut: the
    /// chain is re-walked from genesis and the same state comes back. What the withdrawn device loses
    /// is the ability to keep up at all.
    pub fn export_channel_checkpoint(
        &self,
        channel: &EngineChannelIdentity,
    ) -> Result<EngineSealedField> {
        let state = self.channels.get(channel).ok_or(EngineError::Invalid(
            "no acceptance state is held for this channel",
        ))?;
        let payload = CheckpointPayload {
            channel: channel.clone(),
            records: state.branches.sealed(),
            withdrawals: state.branches.withdrawals().clone(),
            votes: state.branches.votes().clone(),
            floor: seq_floor(&state.floor),
            // ⓘ Derived rather than tracked: an anchor is only ever established for a member coverage
            // confirmed, and confirming a member is what raises their floor — so the floor's DIDs are
            // exactly the people this channel taught this engine about.
            anchors: state
                .floor
                .keys()
                .filter_map(|did| self.identities.get(did))
                .cloned()
                .collect(),
            // ⓘ Derived from the same DIDs, for the same reason: what this channel taught the engine
            // about a member is what this channel's checkpoint owes back.
            devices: self
                .devices
                .iter()
                .filter(|((did, _), _)| state.floor.contains_key(did))
                .map(|((did, key_id), key)| CatalogEntry {
                    did: did.clone(),
                    key_id: key_id.clone(),
                    signing_public: key.to_vec(),
                })
                .collect(),
            chains: state.chains.clone(),
        };
        // ⚠⚠ **One buffer is not enough on its own, because a buffer that grows is several.** The
        // chain keys and the head's wrap are in here, and a plain `Zeroizing<Vec<u8>>` would have left
        // a copy of every prefix of them in freed memory as it reallocated. [`SecretBuffer`] owns its
        // own growth and wipes what it abandons; the format number stays the first four bytes, ahead
        // of anything a parser has to look at.
        let mut bytes = SecretBuffer::with_prefix(&CHECKPOINT_FORMAT.to_le_bytes());
        serde_json::to_writer(&mut bytes, &payload)
            .map_err(|_| EngineError::Invalid("checkpoint does not serialize"))?;
        let sealed =
            checkpoint::seal_checkpoint(&self.account_key().checkpoint_key(), bytes.as_slice())?;
        Ok(EngineSealedField {
            iv: b64(&sealed.iv),
            ciphertext: b64(&sealed.ciphertext),
            key_version: Some(self.account_key_version()),
        })
    }

    /// Move a checkpoint sealed under an older account key version onto the current one.
    ///
    /// ⚡⚡ **A rotation's other half, and it does not disturb the session.** Holding the old version
    /// keeps *this* machine reading its own past; it does nothing for a machine taken in afterwards,
    /// which was never a recipient of that version. Re-sealing is what makes a stored position reach
    /// the devices the account currently has — and doing it by opening bytes rather than by importing
    /// state is what keeps it from rolling a live chain back to a position it has already passed.
    ///
    /// ⓘ **Deliberately blind to the payload.** The format number inside is not read, because a
    /// checkpoint this build cannot *parse* is still one it must not destroy — re-sealing preserves it
    /// for a build that can. What is checked is what always is: the seal, which is what proves this
    /// identity wrote these bytes and that nothing has altered them.
    pub fn reseal_channel_checkpoint(
        &self,
        field: &EngineSealedField,
    ) -> Result<EngineSealedField> {
        let sealed = to_sealed(field)?;
        let bytes = checkpoint::open_checkpoint(
            &self.account_key_at(field.key_version)?.checkpoint_key(),
            &sealed,
        )?;
        let out = checkpoint::seal_checkpoint(&self.account_key().checkpoint_key(), &bytes)?;
        Ok(EngineSealedField {
            iv: b64(&out.iv),
            ciphertext: b64(&out.ciphertext),
            key_version: Some(self.account_key_version()),
        })
    }

    /// Load a channel's acceptance state this identity sealed earlier, and resume the chain from it.
    ///
    /// Refused when the engine already holds state for the channel: a live chain is not rolled back
    /// by an import, whatever the import says. An engine that should prefer a checkpoint over what it
    /// has accepted since is a fresh engine.
    ///
    /// ⚡ **Nothing is installed unless the whole import succeeds, access included.** The head's root is
    /// taken up *before* the state goes in, so a checkpoint whose head carries a broken wrap for this
    /// device is refused entire and can be handed in again once the fault is fixed — rather than half
    /// applied, with a second attempt answered *acceptance state for this channel is already held*. ⓘ
    /// The same head walked from genesis refuses for the same reason, so neither route is the lucky one.
    pub fn import_channel_checkpoint(
        &mut self,
        field: &EngineSealedField,
    ) -> Result<EngineChannelHead> {
        let sealed = to_sealed(field)?;
        // ⛔ The version the field names, never the one this session happens to be on. A checkpoint
        // written before a revoke is sealed under the key the revoke drew away from, and this engine
        // holds that key precisely so the account can still read its own channels afterwards.
        let key = self.account_key_at(field.key_version)?.checkpoint_key();
        let bytes = checkpoint::open_checkpoint(&key, &sealed)?;
        // ⚡⚡ The version is **looked at**, not parsed out of the payload — four leading bytes, before
        // anything decides what shape the rest is. A number a decoder has to succeed at to read is a
        // number that only works when it is not needed.
        let version = bytes
            .get(..CHECKPOINT_VERSION_LEN)
            .and_then(|head| <[u8; CHECKPOINT_VERSION_LEN]>::try_from(head).ok())
            .map(u32::from_le_bytes)
            .ok_or(EngineError::Invalid(
                "this checkpoint was written in a format this engine does not know",
            ))?;
        // ⚠ Refused rather than read hopefully. The seal proves this identity wrote it; it says
        // nothing about which shape was written, and a newer host's layout decoded as this one is a
        // silently wrong chain position.
        if version != CHECKPOINT_FORMAT {
            return Err(EngineError::Invalid(
                "this checkpoint was written in a format this engine does not know",
            ));
        }
        let CheckpointPayload {
            channel,
            records,
            withdrawals,
            votes,
            floor,
            anchors,
            devices,
            chains,
        } = serde_json::from_slice(&bytes[CHECKPOINT_VERSION_LEN..])
            .map_err(|_| EngineError::Invalid("checkpoint does not parse"))?;
        if self.channels.contains_key(&channel) {
            return Err(EngineError::Invalid(
                "acceptance state for this channel is already held",
            ));
        }
        // ⚡ And the head's root comes back with it where this session can open it — the wrap is inside
        // the state being loaded, so a restore that left it shut would have made `holdsEpoch` false
        // about an epoch this engine had accepted and could read.
        // ⚠ Folded into a copy first: a checkpoint that disagrees with this session about who somebody
        // is refuses the whole import, and a refusal that had already rewritten half the address book
        // would be a refusal in name only.
        let mut identities = self.identities.clone();
        for incoming in anchors {
            match identities.get_mut(&incoming.did) {
                Some(mine) => mine.merge(incoming)?,
                None => {
                    identities.insert(incoming.did.clone(), incoming);
                }
            }
        }
        // ⓘ The catalog is merged before anything is installed, for the reason the anchors are: a
        // checkpoint that contradicts this session about what a device key **is** refuses the whole
        // import rather than half of it.
        let restored: Vec<CatalogRow> = devices
            .into_iter()
            .map(|e| {
                Ok((
                    (e.did, e.key_id),
                    to_array::<SIGN_KEY_LEN>(
                        &e.signing_public,
                        "device signing public must be 32 bytes",
                    )?,
                ))
            })
            .collect::<Result<_>>()?;
        // ⚠⚠ **The catalog's verdict before the root is taken up, not after.** Holding first and
        // adopting second meant an import the catalog refused had already installed a key for a
        // channel this engine then had no acceptance state for — and the retry, once the fault was
        // fixed, met a root it could not explain. ⓘ [`Engine::open_epoch`] reads and installs nothing,
        // so it can stay above the line; `hold` is the first mutation and everything under it is
        // infallible.
        let fresh = self.stage_devices(restored)?;
        // ⚡⚡ **The answer is re-derived rather than restored**, because it is `f(evidence)` and a
        // sealed verdict is a second answer to a question the function already answers. A build whose
        // canonicalization was corrected would otherwise come back from a checkpoint still believing
        // the old one — [[I13]] failing across a restart instead of across a network.
        let branches = Branches::restore(&channel.founded_by, records, withdrawals, votes)?;
        // ⚠ Every branch's root, not the tip's: a losing branch's messages stay readable, and every
        // epoch below the tip is one this device is still expected to be able to open.
        let mut roots = Vec::new();
        for branch in branches.all() {
            if let Some(key) = self.open_epoch(&channel.founded_by, &branch.bundle)? {
                roots.push(((branch.branch_id.clone(), branch.bundle.clone()), key));
            }
        }
        // ⚠⚠ **And the whole set of them is decided before any of it goes in.** Held one at a time
        // after the state was installed, a checkpoint whose second root met a slot already holding a
        // different key was refused with the first already taken up and the channel already restored.
        let staged = self.stage_holds(&channel, roots)?;
        // ⚠⚠ **The chains are counted before they are installed, because arriving whole was a way
        // round every ceiling that guards them.** [`Chains::recv_prepare`] refuses the chain that
        // would cross a limit; a checkpoint put the whole set in at once and was asked nothing. ⓘ
        // Sealed state is this identity's own, so this is defence in depth rather than a hole a
        // stranger reaches — what it actually buys is that a build which *lowers* a limit cannot be
        // walked back over it by its own older checkpoint.
        chains.within_limits(self.chains_elsewhere(&channel))?;
        self.install_devices(fresh);
        let state = ChannelState {
            branches,
            floor: floor.iter().map(|f| (f.did.clone(), f.seq)).collect(),
            chains,
        };
        let summary = head_of(&channel, &state);
        self.identities = identities;
        self.channels.insert(channel.clone(), state);
        self.install_holds(&channel, staged);
        Ok(summary)
    }
}
