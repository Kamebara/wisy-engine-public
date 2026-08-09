//! Quoting a message from an epoch the conversation has left.
//!
//! ⚡⚡ **Two calls, and neither of them takes an epoch, a branch or a root.** A caller hands in the
//! *parent message* — the sealed bytes it already has — and the engine works out which epoch that was
//! written in by matching the parent's `branchTag` against the roots it holds. That is the same
//! selector [`Engine::open_message`] uses and it is chosen for the same reason: a `sealAtEpoch(id)`
//! would be a caller picking the key schedule its own quotation is judged under, which is the input
//! D57 deleted from the message path. ⇒ there is no way to reach a historical key schedule here
//! except by producing a message that was written under it.
//!
//! ⚠⚠ **Nothing in this module touches engine state, in either direction.** No chain is allocated, no
//! position spent, no root taken up or dropped — a quotation is sealed with a key derived on the spot
//! from a root already held, and opened the same way. So *a refusal changes nothing* is not a property
//! that had to be arranged here; it is what the shape is.

use super::*;

use super::messaging::signed_view;
use wisy_protocol::quote::{
    open_quote, quote_key, seal_quote, sign_quote, verify_quote, QuotedParent, SealedQuote,
    QUOTE_SALT_LEN,
};

impl Engine {
    // --- quoting across an epoch boundary ---------------------------------

    /// Seal a fragment of `parent` under the epoch `parent` itself was written in.
    ///
    /// The reply carrying it is an ordinary message on the current tip — this call is only about the
    /// quotation inside it, which must stay unreadable to anybody the parent's epoch excluded.
    ///
    /// ⛔ **The parent is verified before anything is derived, and verified as a message.** Its device
    /// signature is checked against the historical branch's own pinned snapshot, and its sender is
    /// checked against that branch's signed member set — because a caller that could quote an
    /// unverified message could quote a fabricated one, and the fabrication would come back to every
    /// old member sealed under a real epoch key, which is exactly the shape of a forged citation.
    ///
    /// ⛔ **And the author is checked against the same branch.** Only somebody that epoch's member set
    /// names, on a device it names, may write a fragment under it — otherwise a member who joined
    /// later, holding no root, could still not seal one, but a member who *left* could. ⓘ Which is the
    /// one asymmetry worth stating plainly: leaving never took away the roots already held, so a
    /// former member quoting their own history is quoting something they can still read anyway.
    ///
    /// ⚠ Errors — and none of them moves anything: no root of this channel answers the parent's tag
    /// ([`EngineError::EncryptedHistory`]), the parent does not verify, the parent's sender or this
    /// author is not admissible on that branch, or this device does not hold the signing key named.
    pub fn seal_quote(
        &self,
        channel: &EngineChannelIdentity,
        key_id: &str,
        parent: &EngineSealedMessage,
        fragment: &[u8],
    ) -> Result<EngineSealedQuote> {
        let held = self.held_by_branch_tag(channel, &parent.branch_tag)?;
        let branch = held.branch.as_ref().expect("matched on a branch");
        self.check_admissible(branch, &parent.sender_did, &parent.sender_key_id)?;
        self.verify_parent(branch, parent)?;
        // ⓘ The author's own admissibility, on the historical branch rather than on the tip.
        self.check_admissible(branch, &self.did, key_id)?;
        let device = self.device_keys.get(key_id).ok_or(EngineError::Invalid(
            "this device key is not loaded, so nothing here can sign as it",
        ))?;

        // ⚠ Everything fallible before the draws, and both draws before anything is derived: a
        // platform out of randomness half way through would otherwise leave a salt with no fragment.
        let mut salt = [0u8; QUOTE_SALT_LEN];
        wisy_crypto::random::fill(&mut salt)?;
        let mut iv = [0u8; NONCE_LEN];
        wisy_crypto::random::fill(&mut iv)?;
        let salt = b64(&salt);

        let key = quote_key(held.root.as_slice(), &branch.branch_id, &salt);
        let parent_at = QuotedParent {
            branch_tag: &parent.branch_tag,
            sender_did: &parent.sender_did,
            sender_key_id: &parent.sender_key_id,
            pos: parent.pos,
        };
        // ⓘ The same value twice rather than a closure: the ciphertext is not known when the AAD is
        // computed and is part of what the signature covers, so the two views differ in exactly one
        // field — and `..` past a borrow says that more plainly than a lifetime-generic helper would.
        let sealing = SealedQuote {
            protocol_version: branch.protocol_version,
            parent: parent_at,
            author_did: &self.did,
            author_key_id: key_id,
            salt: &salt,
            iv: &iv,
            ciphertext: &[],
        };
        let ciphertext = seal_quote(&key, &sealing, &iv, fragment);
        let signature = sign_quote(
            device,
            &SealedQuote {
                ciphertext: &ciphertext,
                ..sealing
            },
        )
        .to_vec();
        Ok(EngineSealedQuote {
            parent_branch_tag: parent.branch_tag.clone(),
            parent_sender_did: parent.sender_did.clone(),
            parent_sender_key_id: parent.sender_key_id.clone(),
            parent_pos: parent.pos,
            author_did: self.did.clone(),
            author_key_id: key_id.to_string(),
            salt,
            iv: iv.to_vec(),
            ciphertext,
            signature,
        })
    }

    /// Open a quoted fragment, if this device holds the key of the epoch it was written under.
    ///
    /// ⚡⚡ **[`EngineError::EncryptedHistory`] is the answer a client renders as a lock**, and it is
    /// deliberately not the answer to anything else here. Not holding the key is the forward-secrecy
    /// rule working; a fragment that fails to authenticate is a fault, and a client that could not
    /// tell the two apart would have to show one of them wrongly.
    pub fn open_quote(
        &self,
        channel: &EngineChannelIdentity,
        q: &EngineSealedQuote,
    ) -> Result<Vec<u8>> {
        let held = self.held_by_branch_tag(channel, &q.parent_branch_tag)?;
        let branch = held.branch.as_ref().expect("matched on a branch");
        // ⛔ Rule 0 on the author, before anything is derived: a fragment signed by somebody the
        // parent's epoch never named is not a quotation, whoever can open it.
        self.check_admissible(branch, &q.author_did, &q.author_key_id)?;
        let verify_key = *self
            .devices
            .get(&(q.author_did.clone(), q.author_key_id.clone()))
            .ok_or(EngineError::Invalid(
                "no identity record this engine has established for that author names the device key it claims",
            ))?;
        let iv = to_array::<NONCE_LEN>(&q.iv, "quote iv must be 12 bytes")?;
        let signature = to_array::<64>(&q.signature, "quote signature must be 64 bytes")?;
        let view = SealedQuote {
            protocol_version: branch.protocol_version,
            parent: QuotedParent {
                branch_tag: &q.parent_branch_tag,
                sender_did: &q.parent_sender_did,
                sender_key_id: &q.parent_sender_key_id,
                pos: q.parent_pos,
            },
            author_did: &q.author_did,
            author_key_id: &q.author_key_id,
            salt: &q.salt,
            iv: &q.iv,
            ciphertext: &q.ciphertext,
        };
        // ⛔ Who wrote it before what it says, for [`Engine::open_message`]'s reason: every member of
        // that epoch holds its root, so opening proves the group and the signature proves the person.
        verify_quote(&verify_key, &view, &signature).map_err(|_| {
            EngineError::Invalid("this quotation is not signed by the device it says wrote it")
        })?;
        let key = quote_key(held.root.as_slice(), &branch.branch_id, &q.salt);
        Ok(open_quote(&key, &view, &iv)?)
    }

    /// The root this engine holds that answers one branch tag, or the sentence that says it holds none.
    ///
    /// ⚠⚠ **The refusal is [`EngineError::EncryptedHistory`] and not `Invalid`**, which is the whole
    /// distinction a quotation exists to express: for a message the same condition means *this is not
    /// for me*, and for a fragment of a quoted one it means *this is history from before I arrived*.
    fn held_by_branch_tag(
        &self,
        channel: &EngineChannelIdentity,
        branch_tag: &str,
    ) -> Result<&HeldEpoch> {
        self.epoch_keys
            .iter()
            .find(|((c, _), h)| {
                c == channel && h.branch.as_ref().is_some_and(|b| b.tag == branch_tag)
            })
            .map(|(_, h)| h)
            .ok_or(EngineError::EncryptedHistory(
                "this device holds no key of the epoch that message was written in",
            ))
    }

    /// Rule 0 for one branch: is this DID named by its signed member set, on that device key?
    fn check_admissible(&self, branch: &Branch, did: &str, key_id: &str) -> Result<()> {
        if branch
            .senders
            .get(did)
            .is_some_and(|keys| keys.contains(key_id))
        {
            return Ok(());
        }
        Err(EngineError::Invalid(
            "that epoch's member set does not name that identity on that device key",
        ))
    }

    /// The quoted message's own device signature, checked against the branch it was written on.
    fn verify_parent(&self, branch: &Branch, parent: &EngineSealedMessage) -> Result<()> {
        let verify_key = *self
            .devices
            .get(&(parent.sender_did.clone(), parent.sender_key_id.clone()))
            .ok_or(EngineError::Invalid(
                "no identity record this engine has established for that sender names the device key it claims",
            ))?;
        let signature = to_array::<64>(&parent.signature, "message signature must be 64 bytes")?;
        message::verify_message(
            &verify_key,
            &signed_view(parent, branch.protocol_version),
            &signature,
        )
        .map_err(|_| {
            EngineError::Invalid("the quoted message is not signed by the device it says wrote it")
        })
    }
}
