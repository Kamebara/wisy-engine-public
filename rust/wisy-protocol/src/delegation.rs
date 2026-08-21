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
    fn a_device_that_has_not_begun_may_not_act_yet() {
        let me = account();
        let (_, laptop) = device(&me, "laptop", T0);
        assert!(
            !acting_keys(&me.signing_public(), std::slice::from_ref(&laptop), T0 - 1)
                .contains(&laptop.signing_public)
        );
    }
}
