//! Sealing and opening messages on the v2 ratchet.
//!
//! ⚡⚡ **Rule 0 on both sides, and the branch is chosen from the key store rather than from the wire** —
//! a message names a `branchTag`, which only a holder of the root can compute.

use super::*;

impl Engine {
    // --- messages (v2 ratchet) --------------------------------------------

    /// Seal a message on this channel's canonical branch using the v2 ratchet. `key_id` names which of
    /// this identity's device keys is sending; the position, **and the epoch**, are the engine's.
    ///
    /// ⚡⚡ **It no longer takes an epoch, and that is [[D57]] finally applied on the sending side.**
    /// The branch a message is sealed on is a branch id the engine derived; a caller naming an
    /// epoch was a caller choosing the key schedule its own message would be judged under — the exact
    /// input the receive side has refused since the `branchTag` selector landed. ⇒ the engine reads
    /// its own canonicalization and sends on the tip, which is the same answer every other reader of
    /// the same evidence computes.
    ///
    /// ⚡⚡ **A contested height does not stop the sending, and that is not a concession — it is why
    /// the tip is allowed to retreat at all.** The tip falls back to the highest record reached
    /// without an argument, and epoch keys are cumulative, so every member of the contested height is
    /// still a member of the one below it and still holds its root. ⇒ what stalls at a contested
    /// height is **membership** — join, leave, re-key, revocation — and nothing else, which is
    /// exactly where §*The price, stated exactly where it falls* puts it.
    ///
    /// ⚠ The one case with nothing to send on is an argument at the very bottom, where there is no
    /// record underneath to fall back to.
    ///
    /// ⚠⚠ **`channel` names the key and never travels with the message.** It is how the engine finds
    /// the root, and it deliberately stays out of [`EngineSealedMessage`], because a channel id beside
    /// a ciphertext is the identifier `channelTag` and `channelUriEnc` exist to keep off a public
    /// record. The caller reading a conversation already knows which one it is in.
    pub fn seal_message(
        &mut self,
        channel: &EngineChannelIdentity,
        key_id: &str,
        plaintext: &[u8],
    ) -> Result<EngineSealedMessage> {
        // ⚡ The tip, and a channel whose lowest argument is unresolved has none — see the note above.
        let tip = self
            .channels
            .get(channel)
            .and_then(|s| s.branches.canonical().tip.clone())
            .ok_or(EngineError::Invalid(
                "this channel has no canonical record to send on: its chain is contested, or nothing has been accepted",
            ))?;
        let held = self
            .epoch_keys
            .get(&(channel.clone(), EpochSlot::Published(tip.clone())))
            .ok_or(EngineError::Invalid(
                "this engine does not hold the key of the record this channel is working on",
            ))?;
        // ⚡⚡ **You send into the epoch the chain has arrived at, never into one it has left.** Which
        // is derived rather than flagged: an epoch whose chain state was dropped by
        // [`Engine::forget_epoch`] — or whose root came back out of the History Vault — restarts its
        // send counter at zero, and a restarted counter writes a second message at a coordinate one
        // key has already used.
        let branch = held.branch.as_ref().ok_or(EngineError::Invalid(
            "this epoch has not been accepted at a record yet, so there is no branch to send on",
        ))?;
        // ⛔ Rule 0, on the sending side, and it runs before the counter moves. A key this engine
        // holds is not the same fact as a key this branch admits: a device that was revoked, has
        // expired, or was minted after the epoch was cut is loaded here and named by nothing the
        // branch signed — so every recipient would refuse the message, at a position this chain had
        // already spent. ⓘ The same two set lookups the receive side runs, against the same map.
        if !branch
            .senders
            .get(&self.did)
            .is_some_and(|keys| keys.contains(key_id))
        {
            return Err(EngineError::Invalid(
                "this branch's member set does not name this identity on that device key",
            ));
        }
        // ⚡ **A device this engine does not hold cannot be sent from**, which used to be true only by
        // accident: `key_id` was a string nobody read, so a caller could name any device at all and
        // the message went out under a coordinate its supposed author never touched. Now the key that
        // signs is the key that is named, and there is one place to get it.
        let device = self.device_keys.get(key_id).ok_or(EngineError::Invalid(
            "this device key is not loaded, so nothing here can sign as it",
        ))?;
        // ⚠⚠ **The nonce is drawn before the counter moves.** A platform out of randomness on the
        // draw *after* `send_at` would burn a position on a message that was never written — every
        // reader keeps that position as a hole for the life of the epoch, and the sender can never
        // fill it. ⇒ everything that can fail happens before anything is spent.
        let mut iv = [0u8; NONCE_LEN];
        wisy_crypto::random::fill(&mut iv)?;
        let (root, tag, branch_id, version) = (
            held.root.clone(),
            branch.tag.clone(),
            branch.branch_id.clone(),
            branch.protocol_version,
        );
        let chains = &mut self
            .channels
            .get_mut(channel)
            .ok_or(EngineError::Invalid(
                "no acceptance state is held for this channel",
            ))?
            .chains;
        let (pos, key) = chains.send_at(root.as_slice(), &branch_id, &self.did, key_id)?;
        let coord = RatchetPos {
            branch_id: &branch_id,
            sender_did: &self.did,
            key_id,
            pos,
        };
        let mut sealed = EngineSealedMessage {
            branch_tag: tag,
            sender_did: self.did.clone(),
            sender_key_id: key_id.to_string(),
            pos,
            iv: iv.to_vec(),
            ciphertext: seal_v2(&key, &coord, &iv, plaintext),
            signature: Vec::new(),
        };
        sealed.signature = message::sign_message(device, &signed_view(&sealed, version)).to_vec();
        Ok(sealed)
    }

    /// Open a sealed message. Errors if no held root of this channel answers the tag it was filed
    /// under, if its sender is not one this branch's signed member set names, if its position is
    /// further ahead of the chain than a chain may jump, or if authentication fails.
    ///
    /// ⚡⚡ **The branch is selected here and never accepted from a caller (D57).** `branchTag` is
    /// `HKDF(epochRootKey, channel, branchId)`, so producing one is proof of holding the root, and it
    /// is distinct per record even where one root was used twice; this engine derives the tag of every
    /// branch it holds for the channel and looks for the one that matches. ⇒ the chain runs **tag →
    /// held root → the record that root was accepted at → its CID**, closed at both ends by values the
    /// engine computed itself. A host that mislabels a message finds no match, and one that invents a
    /// label finds no match either — where a `branchId` parameter would have let it choose the key
    /// schedule the message is judged under.
    pub fn open_message(
        &mut self,
        channel: &EngineChannelIdentity,
        msg: &EngineSealedMessage,
    ) -> Result<Vec<u8>> {
        let iv = to_array::<NONCE_LEN>(&msg.iv, "message iv must be 12 bytes")?;
        let held = self
            .epoch_keys
            .iter()
            .find(|((c, _), h)| {
                c == channel && h.branch.as_ref().is_some_and(|b| b.tag == msg.branch_tag)
            })
            .map(|(_, h)| h)
            .ok_or(EngineError::Invalid(
                "no epoch key this engine holds for that channel answers the tag this message was filed under",
            ))?;
        let branch = held.branch.as_ref().expect("matched on a branch");
        // ⛔ Rule 0, and it runs before anything is allocated or derived: two set lookups against the
        // branch's own signed member set and device snapshot. Without it the chain map is keyed on two
        // strings off the wire, and a stranger allocates a chain per invented device id.
        if !branch
            .senders
            .get(&msg.sender_did)
            .is_some_and(|keys| keys.contains(&msg.sender_key_id))
        {
            return Err(EngineError::Invalid(
                "this branch's member set does not name that sender on that device",
            ));
        }
        // ⛔ **Who wrote it, before anything is derived and long before anything is kept.** Opening a
        // ciphertext proves only that somebody holding the epoch root wrote it, and every member holds
        // the root — so the ratchet authenticates the channel and the signature authenticates the
        // person (Q24). ⚡ Running it *first* also costs a forgery one Ed25519 verification instead of
        // up to `MAX_FORWARD_GAP` HKDF derivations, which is the residual D58 left open.
        //
        // ⚡⚡ **The key comes out of the catalog, which is keyed by the device and not by the person.**
        // Reading it off the sender's *current* identity link made a rotation — or a pruned package —
        // destroy the ability to check a signature that was valid when it was written, and made the
        // head's key the answer to a question about a key id the head no longer lists. The branch
        // decides admissibility; the catalog only says what that key **is**.
        let verify_key = *self
            .devices
            .get(&(msg.sender_did.clone(), msg.sender_key_id.clone()))
            .ok_or(EngineError::Invalid(
                "no identity record this engine has established for that sender names the device key it claims",
            ))?;
        let signature = to_array::<64>(&msg.signature, "message signature must be 64 bytes")?;
        message::verify_message(
            &verify_key,
            &signed_view(msg, branch.protocol_version),
            &signature,
        )
        .map_err(|_| {
            EngineError::Invalid("this message is not signed by the device it says wrote it")
        })?;
        let coord = RatchetPos {
            branch_id: &branch.branch_id,
            sender_did: &msg.sender_did,
            key_id: &msg.sender_key_id,
            pos: msg.pos,
        };
        // ⚠⚠ **What the rest of this device is holding, read before the channel is borrowed.** A
        // ceiling that only ever looked at one channel is a ceiling multiplied by however many
        // channels somebody founds — and founding one and naming this device a member costs nothing.
        let elsewhere = self.chains_elsewhere(channel);
        let chains = &mut self
            .channels
            .get_mut(channel)
            .ok_or(EngineError::Invalid(
                "no acceptance state is held for this channel",
            ))?
            .chains;
        let opening = chains.recv_prepare(
            held.root.as_slice(),
            coord.branch_id,
            coord.sender_did,
            coord.key_id,
            coord.pos,
            elsewhere,
        )?;
        // ⚡⚡ **Authenticate, then keep.** A position is consumed because a message was heard at it, and
        // nothing is heard until AES-GCM says so — so a `?` here leaves the chain, the retained holes
        // and every consumed position exactly as they were, and the real message behind the forgery
        // still has its key.
        let plaintext = open_v2(opening.key(), &coord, &iv, &msg.ciphertext)?;
        chains.keep(opening);
        Ok(plaintext)
    }
}

/// Rule 0's admissible senders for one accepted record: every member of its signed member set, mapped
/// to the key ids its device snapshot lists as live for them.
///
/// ⚡⚡ **Both halves come out of the same signed bundle, which is what makes the bound a bound.** The
/// member set says who may speak here and the snapshot says on which devices; a sender named by
/// neither gets no chain, so the number of chains one branch can ever hold is the sum over its member
/// set of its live key ids — a quantity nobody outside the channel can move. ⓘ A member the minter
/// could address no live key of contributes nothing, which is correct: they have no device to send
/// from and the epoch says so on its face.
pub(super) fn admissible_senders(bundle: &EngineBundle) -> BTreeMap<String, BTreeSet<String>> {
    let members: BTreeSet<&str> = bundle.member_set.iter().map(|m| m.did.as_str()).collect();
    bundle
        .device_snapshot
        .iter()
        .filter(|s| members.contains(s.did.as_str()))
        .map(|s| (s.did.clone(), s.key_ids.iter().cloned().collect()))
        .collect()
}

/// One sealed message as the signature over it reads it.
///
/// ⚡ **One wiring, three callers** — sealing, opening, and the test that re-signs a rewritten message.
/// A second copy of *which fields are signed* is a second answer to that question, and the copies only
/// ever disagree in the direction that verifies something.
pub(super) fn signed_view(msg: &EngineSealedMessage, protocol_version: u16) -> SealedMessage<'_> {
    SealedMessage {
        protocol_version,
        branch_tag: &msg.branch_tag,
        sender_did: &msg.sender_did,
        sender_key_id: &msg.sender_key_id,
        pos: msg.pos,
        iv: &msg.iv,
        ciphertext: &msg.ciphertext,
    }
}

/// The selector one held root answers at one record.
///
/// ⚠ **One function rather than the expression written twice**, because the test that proves the
/// branch id belongs in here derives the tag too — and a helper repeating the derivation would have
/// gone on passing with the rule removed from the engine.
pub(super) fn branch_tag_of(
    key: &[u8],
    channel: &EngineChannelIdentity,
    branch_id: &str,
) -> String {
    derive_branch_tag(key, &channel_of(channel), branch_id)
}
