//! Plain translation between the protocol's borrowed types and the engine's owned boundary types, and
//! between a protocol refusal and an [`EngineError`].
//!
//! ⓘ Nothing here decides anything — every function is total or fails on a length. The refusal
//! mappings drop the DID a refusal names on purpose: [`EngineError`] carries `&'static str`, so
//! nothing it returns can be a channel for data.

use super::*;

/// A refusal as an engine error.
///
/// ⓘ The DID inside a refusal is dropped here on purpose: [`EngineError`] carries `&'static str` by
/// design, so nothing it returns can be a channel for data. The message names *what* was wrong, and a
/// caller that needs *who* has both member sets in hand already.
pub(super) fn refused(refusal: Refusal) -> EngineError {
    EngineError::Invalid(match refusal {
        Refusal::NotThisChannel => "the two epochs are not about the same channel",
        Refusal::NotTheNextNumber { .. } => "it is not the next epoch number",
        Refusal::DoesNotFollowThePredecessor => "it does not name the epoch before it",
        Refusal::MinterNotNamed => "it was minted by somebody the previous epoch did not name",
        Refusal::GenesisNotByTheCreator => {
            "the first epoch was not minted by the channel's creator"
        }
        Refusal::CreatorNotInGenesis => "the first epoch does not name its own creator",
        Refusal::GenesisCarriesAdmissions => {
            "the first epoch carries proofs of admission, which it cannot have"
        }
        Refusal::MintedBeforeItsPredecessor { .. } => "it is dated before the epoch it follows",
        // ⚠ Kept apart from the line above, because *dated too early* and *dated at an instant nobody
        // can read back* send a caller to different places: one is a chain to re-walk, the other is a
        // record that has to be minted again.
        Refusal::MintedAtAnUnrepresentableInstant { .. } => {
            "it is dated past the last instant this protocol carries"
        }
        Refusal::BuiltOnADifferentPredecessor { .. } => {
            "it was built on a different member set from the epoch before it"
        }
        Refusal::RulesVersionUnsupported { .. } => {
            "it is judged by a rules version this build does not implement"
        }
        Refusal::RulesVersionWentBackwards { .. } => "it moves the channel's rules backwards",
        Refusal::NotPermittedToMint(_) => "its minter is not allowed to mint in this channel",
        Refusal::NotPermittedToChangeTheRules(_) => {
            "its minter is not allowed to change this channel's rules"
        }
        Refusal::NotPermittedToAdmit(_) => "its minter is not allowed to admit anybody here",
        Refusal::ChannelIsClosed => "the channel is closed and this epoch adds someone",
        Refusal::SelfAdmissionIsNotJustThemselves(_) => {
            "a newcomer's own admission changed something besides admitting them"
        }
        Refusal::DuplicateMember(_) => "a member set names somebody twice",
        Refusal::RoleChanged(_) => "a member's role changed in a mint",
        Refusal::NewcomerIsOperator(_) => "a newcomer arrived as an operator",
        Refusal::RecipientNotNamed(_) => {
            "a key is wrapped for somebody the member set does not name"
        }
        Refusal::MemberNotWrappedFor(_) => "a named member has no wrapped key",
        Refusal::DuplicateRecipient(_) => "somebody is wrapped for more than once",
        // ⚡ Named one by one rather than falling to the line below, because these are the refusals a
        // caller acts on: *reissue the invitation*, *ask the issuer to re-sign*, *this door is shut*.
        // ⓘ A catch-all here would have made every admission failure the same sentence, which is how a
        // rule that stopped running becomes indistinguishable from one that refused.
        Refusal::GatedWithoutAGate => "the channel is gated and its rules name no gate",
        // ⛔ Its own sentence, because it is not an objection to anybody's bytes: the channel's gate is
        // the previous protocol's, and this build cannot operate one. A caller acts on it by saying so,
        // not by asking for another signature.
        Refusal::GateKeyNotEd25519(_) => {
            "the channel's gate is not a gate this version can operate"
        }
        // ⛔⛔ **A different sentence, because it is a different fault.** The key is the right shape and
        // is not a key: either nothing can verify under it or **anything** can. ⓘ Kept apart from the
        // line above so a caller cannot read *published a door that opens for everybody* as *wrote this
        // channel with an older client*.
        Refusal::GateKeyUnusable => "the channel's gate key is not a usable verify key",
        Refusal::AdmissionProofMissing(_) => "a newcomer arrives with no proof of admission",
        Refusal::AdmissionForANonNewcomer(_) => {
            "an admission proof is for somebody this epoch does not add"
        }
        Refusal::DuplicateAdmission(_) => "a newcomer carries more than one proof",
        Refusal::AdmissionVersionUnsupported { .. } => {
            "an admission proof is written in a format this build does not read"
        }
        Refusal::AdmissionModeMismatch(_) => "an admission proof is for a different kind of door",
        Refusal::AdmissionRulesVersionMismatch(_) => {
            "an admission proof was issued under different rules than it is redeemed under"
        }
        Refusal::AdmissionOutsideItsWindow(_) => {
            "an admission proof has expired or is not yet valid"
        }
        // ⚠ Its own sentence, and kept apart from the one above. *Expired* is a fact about a clock and
        // a person can act on it; this is a document that cannot be carried at all, and telling a
        // caller their invitation ran out when the truth is that it can never be read back is a
        // refusal that sends them to reissue the same thing.
        Refusal::AdmissionWindowUnrepresentable { .. } => {
            "an admission proof names an instant this protocol cannot carry"
        }
        Refusal::AdmissionForADifferentChannel(_) => {
            "an admission proof is about a different channel"
        }
        Refusal::AdmissionNamesSomebodyElse(_) => {
            "an admission proof authorises or was signed by somebody else"
        }
        Refusal::AdmissionNotForThisTransition(_) => {
            "an admission proof was not spent on this transition"
        }
        Refusal::AdmissionIssuerNotAuthorised(_) => {
            "an admission proof names an issuer this channel's rules do not authorise"
        }
        Refusal::AdmissionIssuerRemovedInThisTransition { .. } => {
            "an admission proof was issued by somebody this same epoch removes"
        }
        Refusal::AdmissionIssuerKeyIsNotCurrent { .. } => {
            "an admission proof was signed under a key its issuer no longer publishes"
        }
        Refusal::AdmissionIssuerIdentityUnresolved(_) => {
            "the issuer of an admission proof has no identity this reader could resolve"
        }
        _ => "the epoch was refused",
    })
}

/// A device refusal as an engine error. The key id is dropped for the same reason a DID is above.
pub(super) fn device_refused(refusal: device::DeviceRefusal) -> EngineError {
    use device::DeviceRefusal as D;
    EngineError::Invalid(match refusal {
        D::NotSignedByTheIdentity(_) => "a device key is not signed by this identity",
        D::KeyIdIsNotItsContents { .. } => "a device key does not match its own id",
        D::WrongSubject(_) => "a device key belongs to a different account",
        D::ImpossibleWindow(_) => "a device key expires no later than it begins",
        D::LifetimeTooLong { .. } => "a device key claims a longer life than the protocol allows",
        D::BackdatedWindow(_) => "a device key is valid from before it was made",
        D::MalformedPublicKey(_) => "a device key carries a public key nobody can wrap to",
        D::TooManyDeviceKeys { .. } => {
            "this identity lists more device keys than the protocol allows"
        }
        D::DuplicateKeyId(_) => "a device key is listed twice",
        D::RevokedBeforeIssued(_) => "a device key was revoked before it was made",
        D::InstantUnrepresentable(_) => {
            "a device key is dated past the last instant this protocol carries"
        }
        _ => "a device key was refused",
    })
}

/// Rebuild the protocol-layer packages from the record's own device list.
pub(super) fn to_device_packages(keys: &[EngineDeviceKey]) -> Result<Vec<DeviceKeyPackage>> {
    keys.iter()
        .map(|d| {
            Ok(DeviceKeyPackage {
                key_id: d.key_id.clone(),
                did: d.did.clone(),
                device_id: d.device_id.clone(),
                ecdh_public: to_array::<65>(&d.ecdh_public, "device ecdh public must be 65 bytes")?,
                mlkem_public: d.mlkem_public.clone(),
                signing_public: to_array::<32>(
                    &d.signing_public,
                    "device signing public must be 32 bytes",
                )?,
                not_before: d.not_before,
                not_after: d.not_after,
                created_at: d.created_at,
                revoked_at: d.revoked_at,
                signature: to_array::<64>(&d.signature, "device signature must be 64 bytes")?,
            })
        })
        .collect()
}

pub(super) fn to_engine_device_key(pkg: &DeviceKeyPackage) -> EngineDeviceKey {
    EngineDeviceKey {
        key_id: pkg.key_id.clone(),
        did: pkg.did.clone(),
        device_id: pkg.device_id.clone(),
        ecdh_public: pkg.ecdh_public.to_vec(),
        mlkem_public: pkg.mlkem_public.clone(),
        signing_public: pkg.signing_public.to_vec(),
        not_before: pkg.not_before,
        not_after: pkg.not_after,
        created_at: pkg.created_at,
        revoked_at: pkg.revoked_at,
        signature: pkg.signature.to_vec(),
    }
}

pub(super) fn role_of(is_operator: bool) -> Role {
    if is_operator {
        Role::Operator
    } else {
        Role::Member
    }
}

pub(super) fn member_set_entry(e: MemberSetEntry) -> EngineMemberSetEntry {
    EngineMemberSetEntry {
        did: e.did,
        is_operator: matches!(e.role, Role::Operator),
    }
}

pub(super) fn device_wrap(
    member_did: String,
    key_id: String,
    w: WrappedEpochKey,
) -> EngineWrappedKey {
    EngineWrappedKey {
        member_did,
        key_id,
        ephemeral_public: w.ephemeral_public.to_vec(),
        iv: w.iv.to_vec(),
        encrypted_key: w.encrypted_key,
        kem_ciphertext: w.kem_ciphertext,
    }
}

/// The two digests a protocol-5 bundle signs, computed from the boundary types.
///
/// ⓘ One function, used by the minter and by the verifier. Two copies of a canonicalisation are two
/// canonicalisations, and the second one is discovered by a signature that stops checking out.
pub(super) fn digests(
    wraps: &[EngineWrappedKey],
    snapshot: &[EngineDeviceSnapshot],
    not_wrapped: &[EngineNotWrapped],
) -> Result<(String, String)> {
    let recipients: Vec<DeviceRecipient> = wraps
        .iter()
        .map(|w| DeviceRecipient {
            did: &w.member_did,
            key_id: &w.key_id,
        })
        .collect();
    let converted: Vec<WrappedEpochKey> = wraps
        .iter()
        .cloned()
        .map(to_wrapped_epoch_key)
        .collect::<Result<_>>()?;
    let entries: Vec<DeviceWrapDigestEntry> = recipients
        .iter()
        .zip(&converted)
        .map(|(recipient, wrapped)| DeviceWrapDigestEntry { recipient, wrapped })
        .collect();
    let wraps_digest = wire::device_wraps_digest(&entries);

    let key_ids: Vec<Vec<&str>> = snapshot
        .iter()
        .map(|s| s.key_ids.iter().map(String::as_str).collect())
        .collect();
    let snapshots: Vec<DeviceSnapshot> = snapshot
        .iter()
        .zip(&key_ids)
        .map(|(s, ids)| DeviceSnapshot {
            did: &s.did,
            identity_record_id: &s.identity_record_id,
            identity_seq: s.identity_seq,
            key_ids: ids,
        })
        .collect();
    let missed: Vec<NotWrapped> = not_wrapped
        .iter()
        .map(|n| NotWrapped {
            did: &n.did,
            identity_record_id: &n.identity_record_id,
            identity_seq: n.identity_seq,
        })
        .collect();
    Ok((
        wraps_digest,
        wire::device_claims_digest(&snapshots, &missed),
    ))
}

/// Read the boundary policy into the protocol's own type.
///
/// ⚠ Every token is refused rather than defaulted. A policy field that fell back to a value when it
/// could not be read would be the *"no field ⇒ no check"* failure with an extra step: the epoch would
/// verify under rules nobody wrote.
pub(super) fn to_policy(p: &EnginePolicy) -> Result<Policy> {
    Ok(Policy {
        rules_version: p.rules_version,
        join: match p.join.as_str() {
            "open" => Join::Open,
            "invite" => Join::Invite,
            "gated" => Join::Gated,
            "closed" => Join::Closed,
            _ => return Err(EngineError::Invalid("unknown join policy")),
        },
        gate: match &p.gate {
            None => None,
            // ⚡⚡ **There is no pairing left to get wrong, and that is D32.1a in the type system.**
            // This used to reject `("epoch-code", Some(_))` and `("question", None)`, because one
            // variant had a public key and the other could not have one — a field half the shapes
            // could not fill. Both kinds are signing authorities now, so a gate **always** has a
            // verify key and the only malformed gate left is one naming a kind nobody defined.
            Some(g) => Some(Gate {
                kind: match g.kind.as_str() {
                    "epoch-code" => GateKind::EpochCode,
                    "question" => GateKind::Question,
                    _ => return Err(EngineError::Invalid("unknown gate kind")),
                },
                verify_key: g.verify_key.clone(),
            }),
        },
        may_mint: to_authority(&p.may_mint)?,
        may_admit: to_authority(&p.may_admit)?,
        may_change_policy: to_authority(&p.may_change_policy)?,
    })
}

/// A protocol-5 bundle above genesis names the predecessor it was built on, both ways.
///
/// ⚡⚡ **`Option` is genesis's, not a writer's.** Both fields exist as options because height 1 has no
/// predecessor and no encoding can supply a statement nobody made — the same rule the epoch-key
/// commitment applies to `previousBranchId`. What they must never be is *optional to state*: an
/// optional field is a check a writer can decline, and the rule checks a claim rather than deciding
/// whether the claim was worth making.
///
/// ⓘ The two are not duplicates of each other. The member-set hash is what a verifier can check
/// offline against a predecessor already in hand; the branch id is what pins *which* of two rivals at
/// that height — and since D64 the engine can **check** it rather than carry it, because a branch id
/// is derived from bytes somebody signed instead of from where they were served.
pub(super) fn names_its_predecessor(
    epoch_number: u64,
    previous_member_set_hash: Option<&str>,
    previous_branch_id: Option<&str>,
) -> Result<()> {
    let genesis = epoch_number == 1;
    let named = previous_member_set_hash.is_some() && previous_branch_id.is_some();
    let silent = previous_member_set_hash.is_none() && previous_branch_id.is_none();
    match (genesis, named, silent) {
        (true, _, true) => Ok(()),
        (true, _, _) => Err(EngineError::Invalid(
            "the genesis epoch names a predecessor",
        )),
        (false, true, _) => Ok(()),
        (false, _, _) => Err(EngineError::Invalid(
            "an epoch above genesis must name the epoch it was built on",
        )),
    }
}

/// The branch id of one epoch bundle — a hash of the bytes its minter signed (D64).
///
/// ⚡⚡ **Computed, never supplied, and the difference is the whole decision.** A caller needs this
/// value to speak *about* a record — to vote for one rival at a contested height, to ask whether its
/// root is held, to forget it — and every one of those calls takes an id. What none of them does is
/// let a caller **introduce** a record under a name of their choosing: the id of an accepted record is
/// derived by this engine from the bundle it accepted, and this function derives it from a bundle the
/// caller already has. Two callers holding one signed record therefore get one answer.
pub fn branch_id(bundle: &EngineBundle) -> Result<String> {
    branch_id_of(bundle)
}

/// The branch id of a bundle this engine holds: a hash of the bytes its minter signed.
///
/// ⚡⚡ **Derived here and never accepted from anywhere.** There is no parameter for it on any engine
/// call, and that is the whole of D64's first clause: a name a caller can supply is a name a caller
/// can duplicate, and one signed record under two names was two records nobody minted. ⓘ Fallible
/// only in the policy translation, which every other reader of this bundle performs too.
///
/// ⚠⚠ **And the property is not *nobody chooses this value*, which would be false.** A minter chooses
/// every field the transcript is taken over, and can grind the hash by re-minting until it likes the
/// result. What no *host, index or caller* can do is relabel an **unchanged signed transcript** — and
/// that is the whole of what the branch id was ever asked to guarantee: the same record is the same
/// record wherever it was served from, and two different signed records are never one.
///
/// ⓘ Grinding buys nothing today because nothing downstream breaks a tie on content:
/// [`wisy_protocol::fork::canonicalize`] resolves a contested height by signature or leaves it
/// contested, and a rule like *the lowest hash wins* is exactly what it refuses to have. ⚠ That is a
/// property of the canonicalizer, so it is a property to keep there — the day a content tie-break is
/// introduced, grindability stops being harmless.
pub(super) fn branch_id_of(bundle: &EngineBundle) -> Result<String> {
    let policy = to_policy(&bundle.policy)?;
    Ok(wire::branch_id(&DeviceBundleHeader {
        protocol_version: bundle.protocol_version,
        channel_id: &bundle.channel_id,
        epoch_id: &bundle.epoch_id,
        epoch_number: bundle.epoch_number,
        previous_epoch_id: bundle.previous_epoch_id.as_deref(),
        created_by: &bundle.created_by,
        created_at: bundle.created_at,
        member_set_hash: &bundle.member_set_hash,
        previous_member_set_hash: bundle.previous_member_set_hash.as_deref(),
        previous_branch_id: bundle.previous_branch_id.as_deref(),
        epoch_key_commitment: &bundle.epoch_key_commitment,
        policy: &policy,
        device_wraps_digest: &bundle.device_wraps_digest,
        device_claims_digest: &bundle.device_claims_digest,
        admissions_digest: &bundle.admissions_digest,
    }))
}

pub(super) fn to_authority(token: &str) -> Result<Authority> {
    match token {
        "any-member" => Ok(Authority::AnyMember),
        "operators" => Ok(Authority::Operators),
        "creator" => Ok(Authority::Creator),
        _ => Err(EngineError::Invalid("unknown authority")),
    }
}

/// The rules a new channel is created with, so a caller does not have to spell out six fields to say
/// *the ordinary thing*. ⓘ `mayChangePolicy: creator` is D42.3's default, and the one value here that
/// is a decision rather than a convenience.
///
/// ⚡⚡ **`join: invite`, and the flip belongs to this commit rather than a later one.** The default was
/// `open` — *a newcomer shows nothing* — for exactly as long as the bundle could not carry a proof: a
/// default demanding a document the wire had no field for would have made every ordinary channel
/// unusable, so the loosening was deliberate, written down, and temporary. The field exists now, so the
/// reason is gone, and **a default is what almost every channel will actually run**: leaving it open
/// would make the door a thing only the careful switch on. ⓘ A channel that genuinely wants anyone to
/// walk in asks for `open` and says so.
pub fn default_policy() -> EnginePolicy {
    EnginePolicy {
        rules_version: wisy_protocol::policy::RULES_VERSION_FLOOR,
        join: Join::Invite.as_wire().to_string(),
        gate: None,
        may_mint: Authority::AnyMember.as_wire().to_string(),
        may_admit: Authority::AnyMember.as_wire().to_string(),
        may_change_policy: Authority::Creator.as_wire().to_string(),
    }
}

/// A coverage refusal as an engine error. The DID and key id are dropped for the reason [`refused`]
/// gives: [`EngineError`] carries `&'static str` so nothing it returns can be a channel for data.
pub(super) fn coverage_refused(refusal: CoverageRefusal) -> EngineError {
    use CoverageRefusal as C;
    EngineError::Invalid(match refusal {
        C::RecipientDeviceNotNamed { .. } => {
            "a key is wrapped for a device this epoch does not list"
        }
        C::DeviceNotWrappedFor { .. } => "a device this epoch lists as live has no wrapped key",
        C::DuplicateDeviceRecipient { .. } => "a device key is wrapped for more than once",
        C::ContradictoryDeviceClaim { .. } => "a member is claimed about twice",
        C::ClaimAboutANonMember { .. } => "the epoch claims something about a non-member",
        C::IncompleteDeviceCoverage { .. } => {
            "a member of the epoch is claimed about in neither list"
        }
        C::RevokedDeviceWrapped { .. } => "a key is wrapped for a device that was not live",
        C::UnjustifiedNotWrapped { .. } => {
            "a member was called unaddressable while their record had a live key"
        }
        C::SequenceIsNotTheRecords { .. } => {
            "a cited identity sequence is not the one that record carries"
        }
        C::StaleIdentitySnapshot { .. } => {
            "it cites an identity record older than one the chain already cited"
        }
        C::MinterKeyIsNotTheirs { .. } => {
            "the bundle's signing key is not the one its minter publishes"
        }
        _ => "the epoch's device coverage was refused",
    })
}

pub(super) fn to_wrapped_epoch_key(w: EngineWrappedKey) -> Result<WrappedEpochKey> {
    Ok(WrappedEpochKey {
        ephemeral_public: to_array::<65>(
            &w.ephemeral_public,
            "ephemeral public key must be 65 bytes",
        )?,
        iv: to_array::<NONCE_LEN>(&w.iv, "wrapped-key iv must be 12 bytes")?,
        encrypted_key: w.encrypted_key,
        kem_ciphertext: w.kem_ciphertext,
    })
}

pub(super) fn to_epoch_ref(r: &EngineEpochRef) -> EpochRef {
    EpochRef {
        founded_by: r.channel.founded_by.clone(),
        channel_id: r.channel.channel_id.clone(),
        epoch_id: r.epoch_id.clone(),
        epoch_number: r.epoch_number,
        previous_epoch_id: r.previous_epoch_id.clone(),
    }
}

pub(super) fn from_epoch_ref(r: EpochRef) -> EngineEpochRef {
    EngineEpochRef {
        channel: EngineChannelIdentity {
            founded_by: r.founded_by,
            channel_id: r.channel_id,
        },
        epoch_id: r.epoch_id,
        epoch_number: r.epoch_number,
        previous_epoch_id: r.previous_epoch_id,
    }
}

/// Read the boundary admission exhibits into the protocol's own borrowed types.
///
/// ⚠ Every token and every signature length is refused rather than defaulted, for the reason
/// [`to_policy`] gives: a field that fell back to a value when it could not be read would be checked
/// against something nobody wrote.
pub(super) fn to_admissions(list: &[EngineAdmission]) -> Result<Vec<Admission<'_>>> {
    list.iter()
        .map(|a| {
            Ok(Admission {
                capability: to_capability(&a.capability)?,
                capability_signature: to_signature(&a.capability_signature)?,
                redemption: to_redemption(&a.redemption),
                redemption_signature: to_signature(&a.redemption_signature)?,
            })
        })
        .collect()
}

/// One capability read into the protocol's borrowed type.
///
/// ⓘ Its own function because the **writing** side needs it too: a capability is signed over the
/// transcript of this shape, and an issuer that assembled its own copy would be a second construction
/// of the one structure whose whole job is to be checked against the first.
pub(super) fn to_capability(c: &EngineAdmitCapability) -> Result<AdmitCapability<'_>> {
    Ok(AdmitCapability {
        v: c.v,
        founded_by: &c.founded_by,
        channel_id: &c.channel_id,
        joiner_did: &c.joiner_did,
        mode: match c.mode.as_str() {
            "gate" => AdmitMode::Gate,
            "invite" => AdmitMode::Invite,
            _ => return Err(EngineError::Invalid("unknown admission mode")),
        },
        issuer: &c.issuer,
        issuer_signing_fp: &c.issuer_signing_fp,
        rules_version: c.rules_version,
        not_before: c.not_before,
        not_after: c.not_after,
    })
}

/// One redemption read into the protocol's borrowed type. ⓘ Infallible — every field is a string or a
/// number, and the signature that covers it is checked separately.
pub(super) fn to_redemption(r: &EngineRedemption) -> Redemption<'_> {
    Redemption {
        v: r.v,
        founded_by: &r.founded_by,
        channel_id: &r.channel_id,
        joiner_did: &r.joiner_did,
        capability_id: &r.capability_id,
        previous_branch_id: &r.previous_branch_id,
        epoch_number: r.epoch_number,
        next_member_set_hash: &r.next_member_set_hash,
    }
}

/// A signature **borrowed** rather than copied, because the exhibit that holds it outlives the view.
fn to_signature(bytes: &[u8]) -> Result<&[u8; 64]> {
    bytes
        .try_into()
        .map_err(|_| EngineError::Invalid("a signature is 64 bytes"))
}

pub(super) fn to_array<const N: usize>(bytes: &[u8], err: &'static str) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| EngineError::Invalid(err))
}

pub(super) fn to_engine_fp(fp: Fingerprints) -> EngineFingerprints {
    EngineFingerprints {
        ecdh: fp.ecdh,
        signing: fp.signing,
        identity: fp.identity,
    }
}

pub(super) fn from_engine_fp(fp: &EngineFingerprints) -> Fingerprints {
    Fingerprints {
        ecdh: fp.ecdh.clone(),
        signing: fp.signing.clone(),
        identity: fp.identity.clone(),
    }
}

// ⓘ The two `PassphraseEnvelope` converters stood here. Nothing crosses the boundary in that shape
// any more: the only thing the engine ever sealed under a typed secret was a v4 gate.
