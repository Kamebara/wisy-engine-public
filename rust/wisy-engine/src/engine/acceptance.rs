//! What a reader checks before an epoch is allowed to move a chain: the bundle on its own bytes, the
//! transition against the predecessor, and the readings that say who each member is.
//!
//! ⚡⚡ **Only what coverage CONFIRMED establishes anything** — a record fetched at an address the epoch
//! never cites comes back `unverified` and establishes nobody.

use super::*;

/// Verify a signed epoch bundle end to end: its member set and its wrap list hash to the values the
/// header claims, and the provisioner's signature covers that header.
///
/// The signature covers two *hashes*, not the two lists themselves — which means a signature that
/// checks out proves nothing on its own about the member set attached beside it. Both are recomputed
/// here first, so a swapped member set is a failure rather than a bundle that still verifies. That
/// member set is the thing a reader acts on: it decides who is allowed to mint the next epoch.
///
/// ⚠ This is cryptography, not authorization. It proves the bundle is intact and that whoever holds
/// `signing_public_key` produced it. Whether that key belongs to `created_by`, and whether
/// `created_by` was entitled to mint this epoch, are decisions a trust layer makes with the previous
/// epoch's member set — the engine has no opinion on either.
///
/// Refuses any protocol version outside [`SUPPORTED_EPOCH_VERSIONS`]. Versions 3 and 4 exist in
/// pre-release data and sign different bytes; this build cannot reproduce them, and pretending
/// otherwise would turn "cannot check" into "checked".
///
/// ⛔⛔ **A set, not an equality, and that was a real fault rather than a refinement.** An equality
/// here means the day a new version is minted is the day every record written before it becomes
/// unreadable to this build — history is not rewritten, so a reader that only accepts *today's*
/// version is a reader that loses the archive at every bump. ⚡ It is also the first check in this
/// function, before the signature, so a shape this build has never been told is reported as
/// [`EngineError::UnsupportedVersion`] and never as a forgery. See `tests/cross-version`, where the
/// published verifier said `bad signature` about a perfectly valid record.
///
/// ⚡⚡ **The coverage rule runs here as far as it can go offline, and no further.** Steps that need the
/// network — did the member's cited identity record really list these keys — need what the *reader*
/// fetched, which this function is not given and must not invent. Everything checkable from the
/// bundle's own bytes runs: each member claimed exactly once and in exactly one list, no claim about a
/// non-member, every wrap addressed to a key the epoch itself lists, and every listed key wrapped for.
/// ⓘ That ordering is deliberate — a client offline on a train refuses a malformed epoch instead of
/// deferring the whole verdict.
pub fn verify_epoch_bundle(bundle: &EngineBundle) -> Result<()> {
    if !SUPPORTED_EPOCH_VERSIONS.contains(&bundle.protocol_version) {
        return Err(EngineError::UnsupportedVersion(bundle.protocol_version));
    }

    let signing = to_array::<32>(
        &bundle.signing_public_key,
        "bundle signing public must be 32 bytes",
    )?;
    let signature = to_array::<64>(&bundle.signature, "bundle signature must be 64 bytes")?;

    names_its_predecessor(
        bundle.epoch_number,
        bundle.previous_member_set_hash.as_deref(),
        bundle.previous_branch_id.as_deref(),
    )?;

    let entries = entries_of(bundle);
    // ⚡⚡ Order is asserted, not inferred from the hash agreeing. The hash is taken over the entries as
    // they arrive, so a minter that never sorted signs the hash of what it published and every check
    // that recomputes it agrees — with itself. ⚠ Strictly ascending, which is also what makes one DID
    // twice, in two roles, a shape the member set cannot represent.
    if !is_canonical(&entries) {
        return Err(EngineError::Invalid(
            "member set is not in canonical order, or names somebody twice",
        ));
    }
    if member_set_hash(&entries) != bundle.member_set_hash {
        return Err(EngineError::Invalid(
            "member set does not hash to the signed memberSetHash",
        ));
    }

    let (wraps_digest, claims_digest) = digests(
        &bundle.device_wraps,
        &bundle.device_snapshot,
        &bundle.not_wrapped,
    )?;
    if wraps_digest != bundle.device_wraps_digest {
        return Err(EngineError::Invalid(
            "device wraps do not hash to the signed deviceWrapsDigest",
        ));
    }
    if claims_digest != bundle.device_claims_digest {
        return Err(EngineError::Invalid(
            "device claims do not hash to the signed deviceClaimsDigest",
        ));
    }
    // ⚡⚡ **The exhibits are checked against the header before anything reads one.** Everything below
    // judges the proofs on their merits; this establishes they are the proofs the minter signed, so a
    // stripped one is a refusal here rather than a `join` rule that quietly had nothing to run on.
    if wire::admissions_digest(&to_admissions(&bundle.admissions)?) != bundle.admissions_digest {
        return Err(EngineError::Invalid(
            "admissions do not hash to the signed admissionsDigest",
        ));
    }

    let policy = to_policy(&bundle.policy)?;
    let header = DeviceBundleHeader {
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
        authority_version: bundle.authority_version,
    };
    // ⛔⛔ Before the signature, so a rule this build has never been told is reported as that and not
    // as a forgery. See [`EngineError::UnsupportedAuthority`].
    delegation::rule_for(bundle.authority_version).map_err(authority_refused)?;
    wire::verify_device_bundle(&signing, &header, &signature)?;

    check_coverage(bundle, &entries, &Default::default(), &Default::default())?;
    Ok(())
}

/// The coverage rule over a bundle, with whatever the reader established about its members.
///
/// ⚡⚡ **And the lists must be the same list.** Everything the caller checked before this proves the
/// bundle is intact — and intact is exactly what a bundle wrapping a key for a device its own snapshot
/// never mentions would be, because the signature covers the digests and every one of them would be
/// correct. Every roster in the system is drawn from the member set, so a passenger admitted this way
/// reads the channel while appearing in no list of who can.
///
/// ⓘ One function for the offline call and the resolved one, differing only in what is passed: two
/// copies of a rule are two rules, and the second one is discovered by a client that disagrees.
pub(super) fn check_coverage(
    bundle: &EngineBundle,
    entries: &[MemberSetEntry],
    resolved: &BTreeMap<&str, ResolvedIdentity>,
    floor: &BTreeMap<String, u64>,
) -> Result<VerifiedCoverage> {
    let recipients: Vec<DeviceRecipient> = bundle
        .device_wraps
        .iter()
        .map(|w| DeviceRecipient {
            did: &w.member_did,
            key_id: &w.key_id,
        })
        .collect();
    let key_ids: Vec<Vec<&str>> = bundle
        .device_snapshot
        .iter()
        .map(|s| s.key_ids.iter().map(String::as_str).collect())
        .collect();
    let snapshots: Vec<DeviceSnapshot> = bundle
        .device_snapshot
        .iter()
        .zip(&key_ids)
        .map(|(s, ids)| DeviceSnapshot {
            did: &s.did,
            identity_record_id: &s.identity_record_id,
            identity_seq: s.identity_seq,
            key_ids: ids,
        })
        .collect();
    let missed: Vec<NotWrapped> = bundle
        .not_wrapped
        .iter()
        .map(|n| NotWrapped {
            did: &n.did,
            identity_record_id: &n.identity_record_id,
            identity_seq: n.identity_seq,
        })
        .collect();
    coverage::verify_device_coverage(
        &CoverageView {
            members: entries,
            recipients: &recipients,
            snapshots: &snapshots,
            not_wrapped: &missed,
        },
        resolved,
        floor,
    )
    .map_err(coverage_refused)
}

/// A DID-keyed sequence map as the boundary's sorted list.
pub(super) fn seq_floor(map: &BTreeMap<String, u64>) -> Vec<EngineSeqFloor> {
    map.iter()
        .map(|(did, seq)| EngineSeqFloor {
            did: did.clone(),
            seq: *seq,
        })
        .collect()
}

/// Which signing key this engine established for each member cited by this epoch.
///
/// ⚡ **One derivation with two readers**, because there is one fact: the acceptance rule asks *which
/// key may have issued this invitation* and gets a fingerprint, and the signature check asks *which key
/// signed these bytes* and gets the key — and a second walk of the same records for the second question
/// is a second answer waiting to disagree with the first.
///
/// ⚡⚡ **Derived, and never accepted.** An invite names the signing key that issued it, and the value
/// that is compared against is built here out of what this engine established for itself: a record that
/// passed [`verify_identity_record`], continued the identity the anchor already held for that DID, and
/// that the **coverage** rule confirmed is the one this epoch cites. ⛔ A host able to state an issuer's
/// key is a host able to state the fingerprint of a key it holds, with every other check still passing —
/// which is why no form of this crosses the boundary as an argument.
///
/// ⓘ It is the key that record publishes at **this epoch's** instant, not the one the DID publishes
/// today. Comparing against today's would make one rotation render every past epoch that ever carried an
/// invitation unwalkable — the same over-binding [[D32.1e]] corrected, one scale up.
///
/// ⚠ The residual is the minter join's, unchanged and not made worse: at **first contact** the oldest
/// record of a walk is adopted rather than proved ([[D56.1]]), so an issuer this engine is meeting for
/// the first time is trusted exactly as far as the caller's oath about whose repository it read.
///
/// ⚡ A member coverage returned as `unverified` contributes **nothing** rather than a key nobody
/// confirmed — so `AdmissionIssuerIdentityUnresolved` is what an unverified issuer produces, which is a
/// refusal and not a skip.
pub(super) fn confirmed_signing_keys(
    readings: &BTreeMap<String, Reading>,
    verified: &VerifiedCoverage,
) -> Vec<(String, ConfirmedKeys)> {
    readings
        .values()
        .filter(|r| verified.confirmed().contains_key(r.did.as_str()))
        .map(|r| {
            (
                r.did.clone(),
                ConfirmedKeys {
                    identity: r.signing,
                    delegated: r.acting.clone(),
                },
            )
        })
        .collect()
}

/// One member's acceptable signing keys, **split by the rule that admits them**.
///
/// ⚡⚡ **Two sets rather than one, because which set applies is a property of the document.** An
/// artefact declaring nothing is judged under the identity-only rule and a device signature on it is
/// inadmissible; one declaring [`delegation::AUTHORITY_VERSION`] admits the live delegates as well.
/// Handing a verifier a single flattened list would decide that question on the artefact's behalf,
/// which is exactly the drift this field exists to end.
pub(super) struct ConfirmedKeys {
    /// The account's own identity signing key — acceptable under every rule there is.
    pub(super) identity: [u8; 32],
    /// The identity key and each device key live at the epoch's instant.
    pub(super) delegated: Vec<[u8; 32]>,
}

impl ConfirmedKeys {
    /// The keys admissible for an artefact declaring `declared`.
    pub(super) fn under(&self, declared: Option<u16>) -> Result<Vec<[u8; 32]>> {
        match delegation::rule_for(declared).map_err(authority_refused)? {
            delegation::AuthorityRule::IdentityOnly => Ok(vec![self.identity]),
            delegation::AuthorityRule::Delegated => Ok(self.delegated.clone()),
        }
    }
}

/// A declared rule this build cannot judge, as the refusal a person is shown.
pub(super) fn authority_refused(refusal: delegation::AuthorityRefusal) -> EngineError {
    match refusal {
        delegation::AuthorityRefusal::Unsupported(v) => EngineError::UnsupportedAuthority(v),
        delegation::AuthorityRefusal::Redundant => EngineError::Invalid(
            "this record declares authority version 0, which is the rule absence already spells",
        ),
    }
}

/// The same finding as fingerprints, which is the form the acceptance rule compares against.
///
/// ⓘ Over the **delegated** set, deliberately: `issuerSigningFp` says *which authority*, and the
/// binding question — whether that key was admissible under the rule the document declares — is
/// settled where the signature is actually checked, in [`verify_admission_signatures`]. A capability
/// that names a device key while declaring no rule therefore passes this comparison and fails that
/// one, so the verdict is the same refusal either way and neither reader has to guess.
pub(super) fn issuer_signing_fps(keys: &[(String, ConfirmedKeys)]) -> Vec<(String, Vec<String>)> {
    keys.iter()
        .map(|(did, ks)| {
            (
                did.clone(),
                ks.delegated.iter().map(signing_fingerprint).collect(),
            )
        })
        .collect()
}

/// Both signatures on every admission exhibit, against keys nobody handed in.
///
/// ⚡⚡ **The obligation [`transition::verify_epoch_transition`] deliberately leaves to its caller**, and
/// the split is the same three-way one `verify_device_bundle` / `verify_minter_key` / the chain rule
/// already use: that layer establishes a proof exists, says what it must say and is spent here; this
/// establishes the right parties made the bytes. All of them, or none of them means anything.
///
/// ⚡ **Two documents, two different keys, and neither is the minter's.** A capability is the *issuer's*
/// — the gate key the predecessor's signed policy names, or the signing key the engine resolved for the
/// inviting member. A redemption is the **joiner's own**, which is what makes `gated` and `invite` mean
/// *nobody enters who has not themselves signed*. ⓘ A minter can therefore carry somebody in and still
/// not be able to manufacture their arrival.
///
/// ⚠⚠ **The gate key comes off the `previous` policy**, never `next`'s: a bundle naming the gate its own
/// capabilities were signed by would be a door that unlocks itself, which is the rule D42 already
/// applies to every other authority.
pub(super) fn verify_admission_signatures(
    admissions: &[Admission],
    previous_policy: &Policy,
    signing_keys: &BTreeMap<&str, &ConfirmedKeys>,
) -> Result<()> {
    for a in admissions {
        // ⚡⚡ **A set, and the try-each is not a weakening.** Every key in it is one the member's own
        // identity signed a package for, and the caller built the set at this epoch's instant — so a
        // revoked device's signature is not "tried and failed", it is not in the list at all.
        let issuer_keys: Vec<[u8; 32]> = match a.capability.mode {
            AdmitMode::Gate => {
                let gate = previous_policy
                    .gate
                    .as_ref()
                    .ok_or(EngineError::Invalid("the channel's rules name no gate"))?;
                vec![to_array::<32>(
                    &b64_decode(&gate.verify_key)?,
                    "a gate verify key is 32 bytes",
                )?]
            }
            // ⓘ Absent rather than wrong when the issuer is unresolved — but the chain rule has
            // already refused that case by name, so reaching it here would mean the two ran out of
            // order.
            //
            // ⛔⛔ **Narrowed by what the capability itself declares.** An invitation that says
            // nothing is judged the way every invitation was before delegation existed, so an old
            // reader and this one give the same verdict about the same bytes — which is the one
            // property a version number is for.
            AdmitMode::Invite => signing_keys
                .get(a.capability.issuer)
                .ok_or(EngineError::Invalid(
                    "no established key for the issuer of an admission proof",
                ))?
                .under(a.capability.authority_version)?,
        };
        if !issuer_keys
            .iter()
            .any(|k| verify_capability(k, &a.capability, a.capability_signature).is_ok())
        {
            return Err(EngineError::Invalid(
                "an admission capability's signature does not verify",
            ));
        }

        let joiner_keys = signing_keys
            .get(a.redemption.joiner_did)
            .ok_or(EngineError::Invalid(
                "no established key for the joiner of an admission proof",
            ))?
            .under(a.redemption.authority_version)?;
        // ⚡ The joiner's set too, and this is the half that makes a second browser able to **enter** a
        // channel rather than only to invite somebody into one.
        if !joiner_keys
            .iter()
            .any(|k| verify_redemption(k, &a.redemption, a.redemption_signature).is_ok())
        {
            return Err(EngineError::Invalid(
                "an admission redemption's signature does not verify",
            ));
        }
    }
    Ok(())
}

/// What one verified identity record establishes, in the shape the acceptance rules read.
pub(super) struct Reading {
    pub(super) did: String,
    /// The record id this reader derived, which is what the minter's claim is compared against.
    ///
    /// ⚡⚡ **It was the CID the caller said it fetched at (D64).** Coverage compares this against what
    /// the minter said it read, so one signed identity record served at two addresses made two honest
    /// readers disagree — the member came back `unverified`, and every device the epoch wrapped for
    /// them stayed uncredited, for nothing anybody had done wrong.
    pub(super) record_id: String,
    pub(super) seq: u64,
    pub(super) live: Vec<String>,
    pub(super) signing: [u8; 32],
    /// Every key this member may sign **for the account** with at the epoch's instant: their identity
    /// key and each live device key ([`wisy_protocol::delegation`]).
    ///
    /// ⚡⚡ **Beside `signing` rather than instead of it**, because the two answer different questions.
    /// `signing` is *which identity this record publishes* — an identity fact, compared against
    /// anchors and fingerprints. This is *who may act right now*, which is an authority fact and
    /// shrinks when a device is revoked. Collapsing them would make a revoked device change the
    /// account's identity, which it does not.
    pub(super) acting: Vec<[u8; 32]>,
    /// The identity fingerprint of the record itself, as [`verify_identity_record`] computed it.
    ///
    /// ⚡ **Carried because [[Q21]] asks a question about *which* identity this is, not about its
    /// keys.** An anchor keeps its retired identities as fingerprints, so telling *the identity this
    /// DID is now* from *one it replaced* is a comparison against this value — and re-deriving it
    /// where the question is asked would be a second answer to what the verifier already computed.
    pub(super) identity_fp: String,
}

impl Reading {
    /// The keys admissible for an artefact of this member's that declares `declared`.
    pub(super) fn keys_under(&self, declared: Option<u16>) -> Result<Vec<[u8; 32]>> {
        match delegation::rule_for(declared).map_err(authority_refused)? {
            delegation::AuthorityRule::IdentityOnly => Ok(vec![self.signing]),
            delegation::AuthorityRule::Delegated => Ok(self.acting.clone()),
        }
    }
}

/// What one DID's records would establish — pending the coverage verdict that decides whether this
/// acceptance may credit them at all.
pub(super) struct Established {
    pub(super) anchor: IdentityAnchor,
    /// Whether this engine had never established an identity for that DID before.
    pub(super) first_contact: bool,
    /// Every device verify key named by **every** record of the walk, not only its last.
    ///
    /// ⚡ A rotation hands in the records in between, and each of them is a verified statement about
    /// devices that were live under it. Reading only the record the walk ends at would learn the
    /// present and drop precisely the history a late reader came for.
    pub(super) devices: Vec<CatalogRow>,
}

/// Everything the resolved records established, including what the *next* acceptance will judge
/// against — kept together because the anchors are only true of a walk that finished.
pub(super) struct Evidence {
    pub(super) readings: BTreeMap<String, Reading>,
    pub(super) established: BTreeMap<String, Established>,
}

/// Verify every resolved record and derive the acceptance facts from what survived.
///
/// ⚡⚡ **Nothing here is taken from an argument that a record can answer.** The signing key, the
/// sequence, and which device keys are live at the epoch's signed instant used to be five loose
/// fields a caller asserted; each is now read off a record that passed [`verify_identity_record`] —
/// signature, fingerprints, device set, rotation chain. A record that fails refuses the whole
/// acceptance: a corrupt exhibit is a fault, where an honest reader that could not resolve somebody
/// simply says nothing.
///
/// ⚠⚠ **One DID, one record.** A member answered for twice used to split — one lookup took the first
/// exhibit, another kept the last — so one "evidence" could answer the minter rule with one key and
/// the coverage rule with another. Two exhibits for one question is a refusal, not a choice.
///
/// ⚠⚠ **And a record is judged against the identity this chain already established for that DID, not
/// on its own.** A record proves things about its own author and nothing about who that author is
/// (D56), so a server that can write into somebody's repository publishes a whole new identity under
/// their DID — new signing key, new device set — and every one-record check passes. What that buys is
/// not academic: the new key then satisfies the minter join, so the epoch it mints is accepted **in
/// that member's name**, and the device set it publishes is who the next epoch is wrapped for. ⇒ the
/// anchor, and a rotation is the one way past it — proved, not asserted.
///
/// ⓘ **What the caller still swears to, now that no address crosses this boundary at all.** *Where a
/// record was fetched from* — the fact that makes it **that DID's** record rather than a well-formed
/// forgery naming that DID — is a fact about the fetch, which an engine with no network can act on but
/// never establish. Handing in a CID never proved it and does not now; what the caller is really
/// asserting is that it read this out of that DID's repository. ⇒ that oath is the one thing the
/// boundary administers instead of checking, and the anchor is what bounds it to **one** moment per DID
/// instead of every epoch for ever.
///
/// ⚠⚠ **And nothing here is committed.** Whether the record answered the question this epoch asked is
/// the coverage rule's verdict, and it has not been reached yet — so what a walk arrives at is handed
/// back for the caller to credit or drop, never written where the next acceptance will read it.
pub(super) fn verify_readings(
    resolved: &[EngineResolvedIdentity],
    created_at: u64,
    identities: &BTreeMap<String, IdentityAnchor>,
) -> Result<Evidence> {
    let mut readings = BTreeMap::new();
    let mut established: BTreeMap<String, Established> = BTreeMap::new();
    for exhibit in resolved {
        // The links this record must attach to, oldest first.
        //
        // ⚡ **Every one of them now carries an identifier, and it is one this engine derives.** The
        // intermediate records of a rotation used to pass `None` — they had no address anybody had
        // reported — and only the last one carried an address the caller said it fetched at. So the
        // equal-sequence rule saw a value chosen by whoever served the bytes, and only sometimes.
        let mut walk: Vec<&EngineIdentityRecord> = exhibit.chain.iter().collect();
        walk.push(&exhibit.record);
        let mut devices = Vec::new();
        let (mut anchor, first_contact) = match identities.get(&exhibit.record.did) {
            Some(known) => (known.clone(), false),
            None => {
                // ⚠⚠ **First contact, named as its own case because it is one.** There is nothing
                // behind the oldest record handed in, so it is *adopted* rather than checked — and
                // the caller is told, because a client that cannot tell this moment from the others
                // is one that can never know when to ask for a Shadow Seal.
                let oldest = walk.remove(0);
                let fp = verify_identity_record(oldest)?;
                devices.extend(devices_of(oldest)?);
                (
                    IdentityAnchor::adopt(oldest, &fp, &verified_record_id(oldest)?),
                    true,
                )
            }
        };
        let mut identity_fp = anchor.head.identity_fp.clone();
        for next in walk {
            let fp = verify_identity_record(next)?;
            identity_fp = fp.identity.clone();
            anchor.admit(next, &fp, &verified_record_id(next)?)?;
            devices.extend(devices_of(next)?);
        }
        established.insert(
            exhibit.record.did.clone(),
            Established {
                anchor,
                first_contact,
                devices,
            },
        );

        let mut packages = to_device_packages(&exhibit.record.device_keys)?;
        // ⚡⚡ **The successions folded in beside the record, and judged at the epoch's own instant.**
        // A device that carried itself forward is still one of this account's devices — the whole
        // point is that it does not have to ask — so its renewed key belongs in exactly the two sets
        // below, wrapped for like every other live key and admitted to sign like every other one.
        // ⛔ And revoking the identity-signed root the succession descends from removes all of them
        // at once, which is why this cannot be a separate list some later rule has to remember.
        // ⓘ A contested device of *theirs* adds no key and stops nothing here: if it leaves them with
        // no live key, coverage says they are unaddressable, in the words it already has.
        packages.extend(renewed_keys(&packages, &exhibit.renewals)?);
        let live = packages
            .iter()
            .filter(|p| p.is_live_at(created_at))
            .map(|p| p.key_id.clone())
            .collect();
        let signing = to_array::<32>(
            &exhibit.record.signing_public,
            "identity signing public must be 32 bytes",
        )?;
        let reading = Reading {
            did: exhibit.record.did.clone(),
            record_id: verified_record_id(&exhibit.record)?,
            seq: exhibit.record.identity_seq,
            live,
            signing,
            // ⚡⚡ Evaluated at the **epoch's own signed instant**, exactly like `live` beside it, and
            // for the same reason: a verdict about who could act is only checkable if it names when.
            acting: delegation::acting_keys(&signing, &packages, created_at),
            identity_fp,
        };
        if readings
            .insert(exhibit.record.did.clone(), reading)
            .is_some()
        {
            return Err(EngineError::Invalid(
                "one member is answered for by two resolved identity records",
            ));
        }
    }
    Ok(Evidence {
        readings,
        established,
    })
}

/// Whether a key reproduces this epoch's published root commitment (manifest item 11).
///
/// One function for every path a root can arrive by — the device wrap and a gate candidate — because
/// two copies of the vouching rule are two rules.
///
/// ⓘ `founded_by` comes in separately because a bundle does not carry it and must not: the founder is
/// established by which repository the channel record was read from and by the genesis anchor this
/// engine holds, and a self-asserted `foundedBy` field would let an impostor copy a whole chain and
/// declare it theirs (D6).
pub(super) fn commits_to(
    founded_by: &str,
    bundle: &EngineBundle,
    key: &[u8; EPOCH_KEY_LEN],
) -> Result<bool> {
    let commitment = epoch_key_commitment(
        key,
        &EpochKeyCommitCtx {
            channel: ChannelIdentity::new(founded_by, &bundle.channel_id),
            epoch_number: bundle.epoch_number,
            previous_branch_id: bundle.previous_branch_id.as_deref(),
            member_set_hash: &bundle.member_set_hash,
        },
    )?;
    Ok(b64(&commitment) == bundle.epoch_key_commitment)
}

/// One channel's acceptance state as the boundary reports it.
///
/// ⚡⚡ **A head is now a reading rather than a record**, so what crosses is the whole answer: where
/// this reader is working, which branches are live, which of them a withdrawal killed, and which valid
/// joins would have to be minted again somewhere else to be on this chain. A caller given only *the
/// head* could not tell a quiet chain from a contested one, and *contested* is the state where a client
/// owes the person an explanation of why membership will not change.
///
/// ⚠ Everything here is expected to move. Protocol 5 v1 has no irreversible field: the tip retreats
/// when new evidence arrives, and that costs no reader anything because epoch keys are cumulative.
pub(super) fn head_of(channel: &EngineChannelIdentity, state: &ChannelState) -> EngineChannelHead {
    let canonical = state.branches.canonical();
    let tip = state.branches.tip();
    EngineChannelHead {
        channel: channel.clone(),
        epoch_id: tip.map(|b| b.bundle.epoch_id.clone()).unwrap_or_default(),
        epoch_number: tip.map(|b| b.bundle.epoch_number).unwrap_or(0),
        branch_id: canonical.tip.clone().unwrap_or_default(),
        seq_floor: seq_floor(&state.floor),
        contested: canonical.contested(),
        branches: canonical.branches.clone(),
        withdrawn: canonical.withdrawn.clone(),
        rebase: canonical
            .rebase
            .iter()
            .map(|r| EngineRebase {
                branch_id: r.branch_id.clone(),
                onto: r.onto.clone(),
            })
            .collect(),
    }
}

/// What the chain rule alone says about `next` following `previous` — **structure, and not a verdict**.
///
/// ⛔⛔ **This was called `verifyEpochTransition`, and the name was the defect.** It reads like the whole
/// security answer for a pair of records and it is not one: it **authenticates no admission exhibit**.
/// Under `gated` every structural field of a forgery can be right — the mode matches the door, the
/// issuer *is* the verify key the predecessor's policy names, the redemption binds this predecessor,
/// this height and this exact membership — and the only thing wrong with it is the pair of signatures.
/// ⇒ it returned `Ok`, which is [[D64.1]]'s rule arriving one level up: **an unchecked field is one a
/// reader eventually mistakes for a checked one, and so is an unchecked half of a verdict.**
///
/// ⚠⚠ **And not for want of the gate key.** The predecessor's signed policy carries the capability's
/// verify key, in an argument this form already has. What it has no route to is the **joiner's**
/// identity, and the redemption is signed by the joiner ⇒ the pair can never both be checked here, and
/// a half-authenticated exhibit reads exactly like a checked one. So it claims none of it.
///
/// ⚡⚡ **[`Engine::accept_epoch`] is the only complete acceptance verdict, and nothing else claims to
/// be.** What this is for is inspection — *what would this record change, and does it hold together as
/// a step* — which is a real question with a display behind it, and it keeps its answer. What it stops
/// doing is answering it under a name that promises more.
///
/// What it does establish: both bundles verify against their own signatures and digests, the height
/// follows, the minter is somebody the predecessor's signed set names, roles were not restated, and the
/// door's *structural* obligations are met. ⚡ It verifies both bundles itself rather than asking the
/// caller to — a member set nobody checked is a list its own author chose, and that includes the
/// predecessor's.
///
/// ⚠ It is not an identity check either. That the signing key belongs to `createdBy` is the identity
/// record's job and is out of band by design.
///
/// `creator_did` is the channel's creator, which a caller walking a chain already established with
/// [`verify_epoch_genesis`]. It is what `mayMint`/`mayAdmit: creator` are measured against.
/// ⓘ Knowing no identities, it can credit no invite: an issuer nothing resolved is a **refusal** rather
/// than a skip, so an `invite` channel is refused here rather than half-checked. Fail-closed by
/// construction — an empty map can only ever refuse. `gated` is the case that reaches the end.
pub fn inspect_epoch_transition(
    previous: &EngineBundle,
    next: &EngineBundle,
    creator_did: &str,
) -> Result<EngineTransitionDelta> {
    check_transition_rule(previous, next, creator_did, &BTreeMap::new())
}

/// The same rule, judged against the issuer signing-key fingerprints a caller **verified for itself**.
///
/// ⚠⚠ **`pub(super)` on purpose.** These fingerprints are an admission authority, so a public form of
/// this would be a host stating which key may issue invitations — and a host that can state that can
/// state the fingerprint of a key it holds, with every other check still passing. The only caller is
/// [`Engine::accept_epoch`], which derives them from records it verified, continued from the anchor,
/// and that the coverage rule confirmed this epoch cites.
///
/// ⚠ And it is still only the rule. The exhibits' signatures are checked by
/// [`verify_admission_signatures`], **after** this, because this is what establishes whose key they had
/// to be signed under — see [`Engine::accept_epoch`], which is where the two are put together.
pub(super) fn check_transition_rule(
    previous: &EngineBundle,
    next: &EngineBundle,
    creator_did: &str,
    issuer_acting_fps: &BTreeMap<&str, Vec<String>>,
) -> Result<EngineTransitionDelta> {
    verify_epoch_bundle(previous)?;
    verify_epoch_bundle(next)?;
    let before = entries_of(previous);
    let after = entries_of(next);
    let (before_policy, after_policy) = (to_policy(&previous.policy)?, to_policy(&next.policy)?);
    // ⚡⚡ **Derived here from the predecessor in hand, and taken from nobody.** A redemption names the
    // one transition it may be spent on by the predecessor's branch id, so the value it is compared
    // against has to be one this verifier computed — see [`crate::branch_id`].
    let previous_branch_id = branch_id_of(previous)?;
    // ⓘ The predecessor's own exhibits are read too, and they matter for nothing here — the door is a
    // rule about `next`. Building both views the same way is the point: a view with a hole in it is a
    // view somebody eventually asks the question the hole answers.
    let (before_admissions, after_admissions) = (
        to_admissions(&previous.admissions)?,
        to_admissions(&next.admissions)?,
    );
    let delta = transition::verify_epoch_transition(
        &view(previous, &before, &before_policy, &before_admissions),
        &view(next, &after, &after_policy, &after_admissions),
        creator_did,
        &previous_branch_id,
        issuer_acting_fps,
    )
    .map_err(refused)?;
    Ok(delta_of(delta))
}

/// Whether a channel's first epoch is one a chain may start from: minted by the channel's creator,
/// and naming them.
///
/// A channel's identifier is the rkey of a record in its creator's own repository, so who the creator
/// is cannot be moved by an index. That anchor is the whole of the genesis rule.
///
/// Verifies the bundle itself first, for the reason given on [`inspect_epoch_transition`].
///
/// ⚡⚡ **And it is a whole answer where that one is a half, because a genesis record carries no
/// exhibits.** An admission proof names a predecessor, and genesis has none — so an epoch that starts
/// a chain and carries one is refused rather than read, and there is no unchecked document left for
/// this to be silent about. ⓘ Still not an identity check, for the reason above.
pub fn verify_epoch_genesis(first: &EngineBundle, creator_did: &str) -> Result<()> {
    verify_epoch_bundle(first)?;
    let entries = entries_of(first);
    let policy = to_policy(&first.policy)?;
    let admissions = to_admissions(&first.admissions)?;
    transition::verify_epoch_genesis(&view(first, &entries, &policy, &admissions), creator_did)
        .map_err(refused)
}

pub(super) fn view<'a>(
    bundle: &'a EngineBundle,
    entries: &'a [MemberSetEntry],
    policy: &'a Policy,
    admissions: &'a [Admission<'a>],
) -> EpochView<'a> {
    EpochView {
        // ⚡ The bundle's own declared version, not this build's. It is what the signature was taken
        // under, so it is what every version rule downstream has to be measured against.
        protocol_version: bundle.protocol_version,
        channel_id: &bundle.channel_id,
        epoch_id: &bundle.epoch_id,
        epoch_number: bundle.epoch_number,
        previous_epoch_id: bundle.previous_epoch_id.as_deref(),
        created_by: &bundle.created_by,
        created_at: bundle.created_at,
        member_set: entries,
        member_set_hash: &bundle.member_set_hash,
        previous_member_set_hash: bundle.previous_member_set_hash.as_deref(),
        policy,
        // ⚡ The record's own exhibits, and the caller has already established they are the ones the
        // header committed to — a view built from a bundle whose `admissionsDigest` was never checked
        // would be the door reading documents nobody signed for.
        admissions,
    }
}

pub(super) fn entries_of(bundle: &EngineBundle) -> Vec<MemberSetEntry> {
    bundle
        .member_set
        .iter()
        .map(|e| MemberSetEntry {
            did: e.did.clone(),
            role: role_of(e.is_operator),
        })
        .collect()
}

pub(super) fn delta_of(delta: TransitionDelta) -> EngineTransitionDelta {
    EngineTransitionDelta {
        added: delta.added,
        removed: delta.removed,
    }
}
