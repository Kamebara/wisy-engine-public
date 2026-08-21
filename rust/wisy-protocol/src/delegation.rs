//! What a device may do in an account's name, and what it may never do.
//!
//! ⚡⚡ **One rule, in one function, because the alternative is four clients answering it.** A device
//! key package is already an identity-signed statement — *these public keys are a device of mine,
//! between these two instants* ([`crate::device`]). Until now that statement authorised the device to
//! **receive**: an epoch key is wrapped to it, and its Ed25519 half says which device sealed a
//! message. This module is the other half of the same statement: the same package also authorises the
//! device to **act**, at a named list of surfaces and nowhere else.
//!
//! ## ⛔⛔ The rule
//!
//! A signature made for `did` is acceptable when it verifies under **either** the identity signing key
//! that `did`'s resolved identity record publishes, **or** the signing key of a device package in that
//! same record which [`DeviceKeyPackage::is_live_at`] accepts at the instant the artefact itself
//! names. Nothing else. In particular no key is acceptable because it *was* live, because it is in the
//! erasure grace window, or because the reader's own clock likes it.
//!
//! ⇒ the whole of the delegation is a set membership test against a list the identity signed and the
//! owner can subtract from. That is what makes [`crate::device`]'s revocation bite on **authority**
//! rather than only on delivery.
//!
//! ## ⛔⛔ The list, and why the refusals are the interesting half
//!
//! | may a live device key sign it | why |
//! |---|---|
//! | an epoch bundle ([`crate::wire::DeviceBundleHeader`]) | ✅ minting is the everyday act — a member who cannot mint cannot admit anybody, and a second browser that cannot admit is a screen |
//! | an admission capability and its redemption ([`crate::capability`]) | ✅ same act one step earlier: issuing an invitation and redeeming one |
//! | a fork withdrawal or vote ([`crate::fork`]) | ✅ a statement about a contest the device is already reading |
//! | **an identity record** ([`crate::wire::IdentityHeader`]) | ⛔ **never.** The record *is* the device list. A device that can rewrite it can add a device, un-revoke itself, and outlive any withdrawal — the revoke would be a request to the party being revoked |
//! | **a device key package** ([`crate::device::package_over`]) | ⛔ **never**, and this is the same refusal one level down. A device that may sign packages signs its own successor for ever, so the 30-day window stops being a window and a compromise becomes permanent |
//! | **a Space founding, profile, policy or founder transition** ([`crate::space`], [`crate::founding`]) | ⛔ **never.** Founder authority is the one standing that survives losing every device, and D68 settles a contested succession on the identity line. A delegated signature there would put a Space inside the blast radius of one browser |
//! | **an archive entry** ([`crate::archive`]) | ⛔ **never** — and here the refusal is structural rather than chosen: the History Vault is sealed to the `vaultSeed`, which no device is given |
//!
//! ⚡ Read the two columns together and the shape is one sentence: **a device may act inside the
//! account; it may not change what the account is.** Everything in the ⛔ half either defines who the
//! account's devices are, or is authority that outlives every one of them.
//!
//! ## ⚠⚠ The residual, named rather than argued away
//!
//! Every artefact here is judged at **the instant it names**, because that is the only instant two
//! readers can agree on ([`crate::wire::DeviceBundleHeader::created_at`]). ⇒ a stolen device key can
//! sign an artefact **backdated** to before its revocation, and that artefact is admissible: it was
//! live then, and it is true that it was. The window is not open-ended — the chain rule refuses a
//! `created_at` below the predecessor's, so what a thief can reach is the interval between the last
//! epoch the account already accepted and the moment of the revoke — but it is not empty, and no
//! signature scheme closes it. What closes it is the same thing that closes it for a stolen identity
//! key: the height contest, where the honest chain keeps minting and the backdated branch does not.

use crate::device::DeviceKeyPackage;

/// The signing-authority rule this build stamps on an artefact a **device** signs.
///
/// ⚡⚡ **This is the wire-level discriminator, and without it the paragraph above is a client
/// setting.** The rule below widened who may sign an epoch bundle, an admission and a fork
/// statement. Both an old reader and a new one call those records *protocol 5* — and they answer
/// **differently** about the validity of the same bytes: the new one accepts a device signature, the
/// old one has never heard of the idea and rejects it. One version giving two verdicts is not a
/// compatibility inconvenience, it is the version number failing at the one job it has.
///
/// ⇒ an artefact that is to be judged under the delegated rule **says so, in its own signed bytes**,
/// and the number is read *before* any signature is checked. A reader that does not implement the
/// number it finds refuses with [`AuthorityRefusal::Unsupported`] — a named, fail-closed state about
/// a rule it does not have, which is a different sentence from *this signature is wrong*.
///
/// ⚠⚠ **And the old reader stops being wrong.** Under the rule it implements — identity only — a
/// device-signed artefact genuinely is inadmissible, and refusing it is the correct answer rather
/// than a disagreement. What changed is that the artefact now declares which question it is asking.
pub const AUTHORITY_VERSION: u16 = 1;

/// Every declared authority version this build knows how to judge, besides the absent one.
///
/// ⓘ A list rather than a ceiling, because *newer* and *understood* are not the same relation and a
/// `>=` test is how a build ends up claiming to implement a rule written after it.
pub const SUPPORTED_AUTHORITY_VERSIONS: &[u16] = &[AUTHORITY_VERSION];

/// Which keys an artefact's signature may verify under.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuthorityRule {
    /// The account's identity signing key, and nothing else.
    ///
    /// ⓘ Every artefact published before this release, and every artefact a single-key session still
    /// signs today — which is why nothing already on a PDS has to move and no deployed reader has to
    /// be upgraded to keep reading it.
    IdentityOnly,
    /// The identity signing key, **or** a device key this account's record publishes and
    /// [`DeviceKeyPackage::is_live_at`] accepts at the artefact's own named instant.
    Delegated,
}

/// Why an artefact's declared authority version cannot be judged at all.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuthorityRefusal {
    /// Declared as `0`, which is the rule that absence already spells.
    ///
    /// ⚠ Refused rather than accepted as a synonym. Two spellings of one rule are two rules the
    /// moment a second implementation writes only one of them into a transcript.
    Redundant,
    /// A rule this build does not implement.
    Unsupported(u16),
}

impl AuthorityRefusal {
    /// The same objection as a fixed, secret-free sentence a binding can hand a host.
    pub fn reason(&self) -> &'static str {
        match self {
            AuthorityRefusal::Redundant => {
                "this record declares authority version 0, which is the same rule as declaring none"
            }
            AuthorityRefusal::Unsupported(_) => {
                "this record is to be judged under a signing rule this build does not implement"
            }
        }
    }
}

/// One row of the signing-authority compatibility table.
///
/// ⚡⚡ **Published as data rather than only as prose, for the same reason
/// [`crate::conformance::catalog`] is.** A compatibility claim written in a changelog is a claim four
/// clients each re-read differently; this is the one a test can be held to and a binding can print.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorityCompatibility {
    /// What the artefact declares — `None` when it declares nothing at all.
    pub declared: Option<u16>,
    /// Which keys may have signed it.
    pub signers: &'static str,
    /// What a reader that predates this table does with it.
    pub older_reader: &'static str,
    /// What a reader implementing this table does with it.
    pub this_reader: &'static str,
}

/// The whole compatibility statement, in the order a reader meets the cases.
///
/// ⛔⛔ **Row 1 is the one that had to exist.** Before it, a device-signed artefact and an
/// identity-signed one were both *protocol 5*, and two compliant readers returned opposite verdicts
/// about the same bytes. Now the artefact says which question is being asked, and both readers answer
/// it the same way: the old one refuses a rule it does not implement, which is the correct answer
/// under the rule it does.
///
/// ⚠⚠ **The old reader's column is the honest limit of this fix.** A client already deployed cannot
/// be told about a field, so it meets a longer transcript and fails the signature. What changed is
/// that every reader *from this release on* reports the true reason, and that a device never signs an
/// artefact an account would have signed identically — so nothing an existing user publishes moves.
pub const AUTHORITY_COMPATIBILITY: &[AuthorityCompatibility] = &[
    AuthorityCompatibility {
        declared: None,
        signers: "the account's identity signing key, and nothing else",
        older_reader: "accepted — the bytes are the ones it has always verified",
        this_reader: "accepted under AuthorityRule::IdentityOnly",
    },
    AuthorityCompatibility {
        declared: Some(AUTHORITY_VERSION),
        signers:
            "the identity key, or a device key package the account publishes and which is live \
                  at the artefact's own signed instant",
        older_reader:
            "refused as a bad signature — it cannot rebuild the transcript, and refusing \
                       is the correct verdict under the identity-only rule it implements",
        this_reader: "accepted under AuthorityRule::Delegated",
    },
];

/// Which rule an artefact declaring `declared` is judged under.
///
/// ⚠ The caller passes what the artefact **says**, and this answers before a signature is verified.
/// Deciding the rule from what the signature happened to verify under is the whole defect: it makes
/// the acceptable set a property of the attempt rather than of the document.
pub fn rule_for(declared: Option<u16>) -> Result<AuthorityRule, AuthorityRefusal> {
    match declared {
        None => Ok(AuthorityRule::IdentityOnly),
        Some(0) => Err(AuthorityRefusal::Redundant),
        Some(v) if SUPPORTED_AUTHORITY_VERSIONS.contains(&v) => Ok(AuthorityRule::Delegated),
        Some(v) => Err(AuthorityRefusal::Unsupported(v)),
    }
}

/// Every key acceptable for this account under `rule`, at `now_ms`.
///
/// ⚡ **The one function every verifier calls**, so *which rule was declared* and *which keys that
/// admits* cannot drift apart in two call sites.
pub fn keys_under(
    rule: AuthorityRule,
    identity_signing_public: &[u8; 32],
    packages: &[DeviceKeyPackage],
    now_ms: u64,
) -> Vec<[u8; 32]> {
    match rule {
        AuthorityRule::IdentityOnly => vec![*identity_signing_public],
        AuthorityRule::Delegated => acting_keys(identity_signing_public, packages, now_ms),
    }
}

/// Every Ed25519 key that may sign for this account at `now_ms`: its identity key, then each live
/// device key, sorted by the raw bytes.
///
/// ⓘ Sorted so that two readers holding the same record produce the same list — this is compared, not
/// iterated for effect, but a set built in two orders is a set two implementations can diff.
pub fn acting_keys(
    identity_signing_public: &[u8; 32],
    packages: &[DeviceKeyPackage],
    now_ms: u64,
) -> Vec<[u8; 32]> {
    let mut keys: Vec<[u8; 32]> = packages
        .iter()
        .filter(|p| p.is_live_at(now_ms))
        .map(|p| p.signing_public)
        .collect();
    keys.sort_unstable();
    keys.dedup();
    // ⚡ The identity key first and outside the sort: it is not a device and never expires, so putting
    // it in the same ordering would invite a later reader to treat the list as homogeneous.
    let mut all = Vec::with_capacity(keys.len() + 1);
    all.push(*identity_signing_public);
    all.extend(keys);
    all
}

/// Whether `candidate` may sign for an account whose identity key and delegates are these.
///
/// ⚠ `delegates` is what a reader **verified**, never what an artefact claimed. The caller resolves
/// the identity record, checks its device set, filters by the artefact's own instant, and hands the
/// result in — the same split every other rule in this crate keeps between *establishing* a fact and
/// *acting* on one.
pub fn may_act(
    candidate: &[u8; 32],
    identity_signing_public: &[u8; 32],
    delegates: &[[u8; 32]],
) -> bool {
    candidate == identity_signing_public || delegates.contains(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::{package_over, DeviceKeyPair, DEVICE_KEY_LIFETIME_MS};
    use crate::identity::Identity;

    const T0: u64 = 1_721_800_000_000;
    const DID: &str = "did:plc:alice";

    fn account() -> Identity {
        Identity::from_seed(&[5u8; 32]).unwrap()
    }

    fn device(
        me: &Identity,
        device_id: &str,
        created_at: u64,
    ) -> (DeviceKeyPair, DeviceKeyPackage) {
        let (pair, _) = DeviceKeyPair::generate().unwrap();
        let (ecdh, mlkem, signing) = (
            pair.ecdh_public(),
            pair.mlkem_public(),
            pair.signing_public(),
        );
        let pkg = package_over(
            me.signing(),
            DID,
            device_id,
            &ecdh,
            &mlkem,
            &signing,
            created_at,
        );
        (pair, pkg)
    }

    #[test]
    fn the_identity_and_every_live_device_may_act() {
        let me = account();
        let (_, laptop) = device(&me, "laptop", T0);
        let (_, phone) = device(&me, "phone", T0);
        let keys = acting_keys(&me.signing_public(), &[laptop.clone(), phone.clone()], T0);

        assert_eq!(keys.len(), 3);
        assert!(may_act(
            &me.signing_public(),
            &me.signing_public(),
            &keys[1..]
        ));
        assert!(may_act(
            &laptop.signing_public,
            &me.signing_public(),
            &keys[1..]
        ));
        assert!(may_act(
            &phone.signing_public,
            &me.signing_public(),
            &keys[1..]
        ));
    }

    #[test]
    fn a_stranger_may_not_act_however_well_formed_their_key_is() {
        // ⚡ The positive control is the test above; without it this passes on an empty list.
        let me = account();
        let (_, laptop) = device(&me, "laptop", T0);
        let stranger = Identity::from_seed(&[9u8; 32]).unwrap();
        let keys = acting_keys(&me.signing_public(), std::slice::from_ref(&laptop), T0);

        assert!(!may_act(
            &stranger.signing_public(),
            &me.signing_public(),
            &keys[1..]
        ));
    }

    #[test]
    fn a_revoked_device_stops_acting_at_the_instant_it_was_revoked() {
        // ⛔⛔ The whole point of the module: revocation has to reach authority and not only delivery.
        let me = account();
        let (_, mut laptop) = device(&me, "laptop", T0);
        laptop.revoked_at = Some(T0 + 1_000);

        let before = acting_keys(
            &me.signing_public(),
            std::slice::from_ref(&laptop),
            T0 + 999,
        );
        assert!(before.contains(&laptop.signing_public));

        let after = acting_keys(
            &me.signing_public(),
            std::slice::from_ref(&laptop),
            T0 + 1_000,
        );
        assert!(!after.contains(&laptop.signing_public));
        // ⚠ And the identity itself is untouched by its device's withdrawal.
        assert_eq!(after, vec![me.signing_public()]);
    }

    #[test]
    fn an_expired_device_stops_acting_although_it_can_still_receive() {
        // ⚠⚠ The erasure grace window keeps the private half alive so a wrap addressed just before
        // expiry still opens. It must not also keep the key *signing* — receiving late is a kindness
        // to the sender, acting late is a month of extra authority nobody asked for.
        let me = account();
        let (_, laptop) = device(&me, "laptop", T0);
        let expiry = T0 + DEVICE_KEY_LIFETIME_MS;

        assert!(acting_keys(
            &me.signing_public(),
            std::slice::from_ref(&laptop),
            expiry - 1
        )
        .contains(&laptop.signing_public));
        assert!(
            !acting_keys(&me.signing_public(), std::slice::from_ref(&laptop), expiry)
                .contains(&laptop.signing_public)
        );
    }

    #[test]
    fn an_undeclared_artefact_is_judged_the_way_it_always_was() {
        // ⚡⚡ The compatibility statement as a test: absence is the old rule, exactly, and the key
        // set it admits is the one key it admitted before this module existed.
        let me = account();
        let (_, laptop) = device(&me, "laptop", T0);
        assert_eq!(rule_for(None), Ok(AuthorityRule::IdentityOnly));
        assert_eq!(
            keys_under(
                AuthorityRule::IdentityOnly,
                &me.signing_public(),
                std::slice::from_ref(&laptop),
                T0
            ),
            vec![me.signing_public()],
        );
    }

    #[test]
    fn a_device_signature_is_admissible_only_where_the_rule_is_declared() {
        let me = account();
        let (_, laptop) = device(&me, "laptop", T0);
        let under_old = keys_under(
            AuthorityRule::IdentityOnly,
            &me.signing_public(),
            std::slice::from_ref(&laptop),
            T0,
        );
        let under_new = keys_under(
            rule_for(Some(AUTHORITY_VERSION)).unwrap(),
            &me.signing_public(),
            std::slice::from_ref(&laptop),
            T0,
        );
        assert!(!under_old.contains(&laptop.signing_public));
        assert!(under_new.contains(&laptop.signing_public));
        // ⚠ And the identity key is in both, so declaring the rule never *narrows* who may sign.
        assert!(under_old.contains(&me.signing_public()));
        assert!(under_new.contains(&me.signing_public()));
    }

    #[test]
    fn the_compatibility_table_covers_every_rule_this_build_implements() {
        // ⚠ The table is the published claim, so a version added without a row would be a rule with
        // no compatibility statement — which is the state this whole field exists to end.
        assert_eq!(
            AUTHORITY_COMPATIBILITY.len(),
            SUPPORTED_AUTHORITY_VERSIONS.len() + 1,
            "one row per supported version, plus the undeclared rule",
        );
        assert_eq!(AUTHORITY_COMPATIBILITY[0].declared, None);
        for v in SUPPORTED_AUTHORITY_VERSIONS {
            assert!(
                AUTHORITY_COMPATIBILITY
                    .iter()
                    .any(|row| row.declared == Some(*v)),
                "supported version {v} has no compatibility row",
            );
        }
    }

    #[test]
    fn a_rule_this_build_does_not_implement_is_a_named_refusal_and_not_a_bad_signature() {
        // ⛔⛔ The honest state. A reader meeting version 9 has no opinion about the signature — it
        // has no opinion about the *document* — and saying so is what stops a future rule being
        // reported to a person as a forgery.
        assert_eq!(rule_for(Some(9)), Err(AuthorityRefusal::Unsupported(9)));
        assert_eq!(rule_for(Some(0)), Err(AuthorityRefusal::Redundant));
        assert!(!AuthorityRefusal::Unsupported(9).reason().is_empty());
    }

    #[test]
    fn a_device_that_has_not_begun_may_not_act_yet() {
        let me = account();
        let (_, laptop) = device(&me, "laptop", T0);
        assert!(
            !acting_keys(&me.signing_public(), std::slice::from_ref(&laptop), T0 - 1)
                .contains(&laptop.signing_public)
        );
    }
}
