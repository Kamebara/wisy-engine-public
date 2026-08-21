//! Signing and reading the two statements that end an argument about a height: a **withdrawal** by a
//! minter who yields, and a **vote** by a member of the authorised set who carries one rival.
//!
//! ⚡⚡ **Both are signed by the identity key and neither is a message**, because what they settle is
//! *which chain this is* — a question every reader of the channel must answer the same way. A rule
//! carried inside an epoch would be a rule readable only by members holding that epoch's root, and a
//! reader deciding the shape of the chain from something it cannot open is exactly the dependency this
//! protocol has no room for.
//!
//! ⚠⚠ **Standing is checked here and the arithmetic is not.** This layer proves the signature, binds
//! it to the DID through the identity anchor, reads the slot off the record this engine accepted, and
//! refuses a signer the slot's own authority never named. What a set of such statements *comes to* is
//! [`wisy_protocol::fork`]'s, and it is deliberately somewhere else: the canonicalization must be a
//! pure function of verified evidence, and a verifier that also decided would be a function of what it
//! happened to be told first.
//!
//! ⚡⚡ **And the three answers here are three, never two.** A statement about a record this engine has
//! not fetched is [`EngineError::MissingDependency`] — *not yet*, state untouched, hand it in again
//! after the record arrives. A statement whose height or parent disagrees with the record it names, or
//! whose signer the slot's authority does not include, is `Invalid` and **nothing is stored**: without
//! that, anybody with a key could grow a channel's persistent evidence with statements that were never
//! going to count for anything.

use super::*;

use wisy_protocol::fork::Standing;
use wisy_protocol::wire::{verify_fork_vote, verify_withdrawal, ForkSlot};

/// The slot a statement is signed under, written once. ⓘ Both kinds sign the same four coordinates
/// and differ in their **domain** — see [`wisy_protocol::wire::withdrawal_transcript`].
fn fork_slot<'a>(channel: &'a EngineChannelIdentity, at: &'a Standing) -> ForkSlot<'a> {
    ForkSlot {
        founded_by: &channel.founded_by,
        channel_id: &channel.channel_id,
        height: at.height,
        parent: at.parent.as_deref(),
    }
}

impl Engine {
    /// Sign a withdrawal: disown whatever this identity minted at one slot.
    ///
    /// ⚠⚠ **It disowns the *slot*, never a named record of this minter's.** A minter who published two
    /// rivals would otherwise withdraw one and keep the other — see
    /// [`wisy_protocol::fork::Withdrawal`].
    ///
    /// ⚡⚡ **And it names nothing else (D63).** The slot is stated and signed directly, so this is the
    /// one call in the fork path that needs no record fetched from anywhere: the height and the parent
    /// are checked against the parent this engine already holds. A minter can therefore end an
    /// argument they have only *heard about*, which is what yielding is for — where naming a rival
    /// meant fetching it first.
    ///
    /// ⚡ **Irrevocable, and there is no revocation call.** A rule that can be taken back is a rule a
    /// reader has to ask *when* about, and *when* is exactly what no reader agrees on.
    pub fn withdraw_at(
        &mut self,
        channel: &EngineChannelIdentity,
        height: u64,
        parent: Option<&str>,
    ) -> Result<EngineForkStatement> {
        let at = self.standing_of_slot(channel, height, parent)?;
        self.standing_of(&at.authorised)?;
        let slot = fork_slot(channel, &at);
        let statement = EngineForkStatement {
            channel: channel.clone(),
            height: at.height,
            parent: at.parent.clone(),
            target: None,
            by: self.did.clone(),
            signing_public_key: self.acting_public().to_vec(),
            signature: self
                .acting()
                .sign(&wire::withdrawal_transcript(
                    &slot,
                    self.declared_authority(),
                ))
                .to_vec(),
            authority_version: self.declared_authority(),
        };
        self.accept_withdrawal(&statement)?;
        Ok(statement)
    }

    /// Sign a vote carrying one rival at a contested height.
    ///
    /// ⓘ `k` of these move the **tip**: a quorum is a working majority's answer to *which one do we
    /// carry*, and a conflicting certificate returns the height to an argument rather than producing a
    /// second answer.
    pub fn vote_for(
        &mut self,
        channel: &EngineChannelIdentity,
        branch_id: &str,
    ) -> Result<EngineForkStatement> {
        let at = self.standing_at(channel, branch_id)?;
        self.standing_of(&at.authorised)?;
        let slot = fork_slot(channel, &at);
        let statement = EngineForkStatement {
            channel: channel.clone(),
            height: at.height,
            parent: at.parent.clone(),
            target: Some(branch_id.to_string()),
            by: self.did.clone(),
            signing_public_key: self.acting_public().to_vec(),
            signature: self
                .acting()
                .sign(&wire::fork_vote_transcript(
                    &slot,
                    branch_id,
                    self.declared_authority(),
                ))
                .to_vec(),
            authority_version: self.declared_authority(),
        };
        self.accept_vote(&statement)?;
        Ok(statement)
    }

    /// Read somebody's withdrawal into this channel's evidence.
    pub fn accept_withdrawal(&mut self, statement: &EngineForkStatement) -> Result<()> {
        if statement.target.is_some() {
            return Err(EngineError::Invalid(
                "a withdrawal names no record, so one carrying a target is not one this engine made",
            ));
        }
        let (signing, signature) = Self::statement_keys(statement)?;
        let at = self.stated_slot(statement)?;
        let slot = fork_slot(&statement.channel, &at);
        verify_withdrawal(&signing, &slot, statement.authority_version, &signature)
            .map_err(|_| EngineError::Crypto("this statement is not signed by the key it names"))?;
        self.admissible(statement, &signing, &at)?;
        self.chain_mut(&statement.channel)?
            .branches
            .adopt_withdrawal(&at, &statement.by)
    }

    /// Read somebody's vote into this channel's evidence.
    pub fn accept_vote(&mut self, statement: &EngineForkStatement) -> Result<()> {
        let target = statement.target.as_deref().ok_or(EngineError::Invalid(
            "a vote is a statement about which record to carry, and this one names none",
        ))?;
        let (signing, signature) = Self::statement_keys(statement)?;
        // ⚠⚠ **A vote's slot is still derived from the record it names and then *compared*.** Naming a
        // target is what a vote is for, so the record has to exist here — and a caller stating a slot
        // its own target does not sit in would otherwise carry a rival into somebody else's argument.
        let at = self.standing_at(&statement.channel, target)?;
        if at.height != statement.height || at.parent != statement.parent {
            return Err(EngineError::Invalid(
                "this statement names a slot the record it is about does not sit in",
            ));
        }
        let slot = fork_slot(&statement.channel, &at);
        verify_fork_vote(
            &signing,
            &slot,
            target,
            statement.authority_version,
            &signature,
        )
        .map_err(|_| EngineError::Crypto("this statement is not signed by the key it names"))?;
        self.admissible(statement, &signing, &at)?;
        self.chain_mut(&statement.channel)?
            .branches
            .adopt_vote(&at, &statement.by, target)
    }

    // --- internals ---------------------------------------------------------

    /// Where one record sits and who was entitled to mint there, off this engine's own records.
    fn standing_at(&self, channel: &EngineChannelIdentity, branch_id: &str) -> Result<Standing> {
        self.chain(channel)?.branches.standing(branch_id)
    }

    /// Where one *stated* slot sits and who was entitled to mint there — read off the parent, never
    /// off the statement. See [`Branches::standing_of_slot`].
    fn standing_of_slot(
        &self,
        channel: &EngineChannelIdentity,
        height: u64,
        parent: Option<&str>,
    ) -> Result<Standing> {
        self.chain(channel)?
            .branches
            .standing_of_slot(height, parent)
    }

    fn chain(&self, channel: &EngineChannelIdentity) -> Result<&ChannelState> {
        self.channels.get(channel).ok_or(EngineError::Invalid(
            "no acceptance state is held for this channel",
        ))
    }

    /// The slot a statement is about, derived without reading a target: the parent fixes both the
    /// height and the authority.
    fn stated_slot(&self, statement: &EngineForkStatement) -> Result<Standing> {
        self.standing_of_slot(
            &statement.channel,
            statement.height,
            statement.parent.as_deref(),
        )
    }

    /// That this identity is one the slot's authority names.
    ///
    /// ⚡ Refused before the signature is made rather than after it is read: a statement this engine
    /// would decline to store is one it should not have put its name on.
    fn standing_of(&self, authorised: &BTreeSet<String>) -> Result<()> {
        if authorised.contains(&self.did) {
            return Ok(());
        }
        Err(EngineError::Invalid(
            "this identity is not one the record below that slot authorised to mint there",
        ))
    }

    /// The two fixed-width fields every statement carries, as arrays.
    fn statement_keys(statement: &EngineForkStatement) -> Result<([u8; 32], [u8; 64])> {
        Ok((
            to_array::<32>(
                &statement.signing_public_key,
                "fork statement signing public must be 32 bytes",
            )?,
            to_array::<64>(
                &statement.signature,
                "fork statement signature must be 64 bytes",
            )?,
        ))
    }

    /// The join to the DID, and the signer's standing in the slot — everything left after a signature
    /// has been proved and before anything is stored.
    ///
    /// ⚠⚠ **A signer the slot's own authority never named is refused rather than kept.** The
    /// canonicalization already filters them out of every quorum, so keeping them changed no answer —
    /// which is precisely why it was worth doing: anybody with a key could otherwise grow this
    /// channel's persistent evidence, and its budget, with statements that were never going to count.
    /// ⓘ The canonicalization keeps its own filter: it is a pure function of whatever it is handed,
    /// and it does not get to assume a caller ran this.
    fn admissible(
        &self,
        statement: &EngineForkStatement,
        signing: &[u8; 32],
        at: &Standing,
    ) -> Result<()> {
        self.bound_to_did(&statement.by, signing, statement.authority_version)?;
        if !at.authorised.contains(&statement.by) {
            return Err(EngineError::Invalid(
                "this statement is made by a DID the record below that slot did not authorise to mint there",
            ));
        }
        Ok(())
    }

    /// That the key which signed is the one this engine has established for that DID.
    ///
    /// ⚠⚠ **The join the transcript cannot make.** A signature proves somebody holding a key wrote the
    /// bytes; `by` is a name written *inside* those bytes. Without this, anybody with any key at all
    /// withdraws in a member's name — and a withdrawal is irreversible, so the damage is not a bad
    /// record but a slot disowned in the name of somebody who never agreed to it.
    ///
    /// ⓘ Judged against the identity's **current** signing key, which is right here and not a Q21
    /// case: a fork statement is an act taken now, not a record being walked, so an identity that has
    /// been replaced does not get to make one.
    fn bound_to_did(&self, did: &str, signing: &[u8; 32], declared: Option<u16>) -> Result<()> {
        // ⛔⛔ Read before anything is compared, so a rule this build does not implement is a named
        // refusal rather than a mismatched key.
        let rule = delegation::rule_for(declared).map_err(authority_refused)?;
        // ⓘ This engine's own DID has no anchor and needs none: the key it would be compared against
        // is the one it just signed with.
        if did == self.did {
            // ⓘ The account's key is always this account's. The **acting** key is admitted only where
            // the statement declares the delegated rule — a statement that declares nothing is judged
            // the way every fork statement was before delegation existed. ⚠ A *sibling* device's
            // statement is refused here either way, and that is the honest limit: a fork statement
            // names no instant, and liveness at an instant is what [`wisy_protocol::delegation`]
            // judges by, so there is nothing to judge a sibling's key against.
            let mine = self.identity_signing_public() == *signing
                || (rule == delegation::AuthorityRule::Delegated
                    && self.acting_public() == *signing);
            return if mine {
                Ok(())
            } else {
                Err(EngineError::Invalid(
                    "this statement names this identity and is signed by another key",
                ))
            };
        }
        let anchor = self.identities.get(did).ok_or(EngineError::Invalid(
            "this engine has established no identity for the DID this statement is made in the name of",
        ))?;
        if anchor.signing_public() != signing.as_slice() {
            return Err(EngineError::Invalid(
                "this statement is signed by a key that is not the current one of the DID it names",
            ));
        }
        Ok(())
    }

    fn chain_mut(&mut self, channel: &EngineChannelIdentity) -> Result<&mut ChannelState> {
        self.channels.get_mut(channel).ok_or(EngineError::Invalid(
            "no acceptance state is held for this channel",
        ))
    }
}
