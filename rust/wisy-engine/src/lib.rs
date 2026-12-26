//! Public API of the Wisy engine.
//!
//! This is the single surface every client depends on. Each platform binding — WASM for the web,
//! UniFFI for mobile, napi for Node and the CLI — is a thin wrapper over this crate and adds no
//! cryptography of its own. Keeping the API here means all clients get identical behavior, verified
//! against the same Known-Answer Test vectors.
//!
//! The core object is [`Engine`]: a session identity plus the epoch keys it holds. Private keys and
//! raw epoch keys never cross this boundary — only ciphertext, signatures, and public metadata. All
//! boundary types ([`crate::types`]) are owned plain data, so a binding maps them mechanically.
//!
//! The metadata-privacy references that need no key ([`derive_channel_ref`], [`derive_invitee_ref`])
//! are re-exported as free functions; the epoch-key-derived tag is [`Engine::channel_tag`].

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod chains;
mod engine;
mod error;
pub mod types;

pub use engine::{
    begin_device_enrollment, branch_id, capability_refusal, complete_device_enrollment, create_dna,
    create_gate, current_signer, decode_dna, default_policy, derive_channel_ref,
    derive_invitee_ref, encode_dna, engine_collection_head, engine_space_authority,
    inspect_epoch_transition, issue_gate_capability, merge_space_authority_floors,
    open_channel_field, resolve_device_keys, seal_channel_field, signer_at_seq,
    space_founder_chain, space_founder_key, space_founder_transition_id, space_policy_head,
    space_policy_id, space_profile_current, space_profile_ref, verified_record_id,
    verified_signers, verify_epoch_bundle, verify_epoch_genesis, verify_identity_record,
    verify_identity_successor, verify_rotation_checkpoint, verify_space_founder_transition,
    verify_space_founder_transition_record, verify_space_genesis, verify_space_policy,
    verify_space_policy_record, verify_space_profile, verify_space_profile_record, Engine,
    EngineCollectionHead, EngineSpaceAuthority, VerifiedRotationCheckpoint, VerifiedSigner,
};
pub use error::{EngineError, Result};
pub use types::*;

pub use wisy_protocol::envelope::capsule;
pub use wisy_protocol::PROTOCOL_VERSION;

/// The last instant an admission window may name.
///
/// ⚡⚡ **It is `Number.MAX_SAFE_INTEGER`, and that is not a coincidence — it is the whole reason.** A
/// capability is a document written by one client and checked by another, so a value one runtime can
/// write and another cannot read back is a rule enforced by a serialiser's error message. ⇒ the bound
/// is the last integer JavaScript carries exactly, which makes *what the browser can hold* and *what
/// the protocol accepts* one number instead of two.
///
/// ⓘ Exported because a host builds the picker: an interface offering *never expires* has to know what
/// the engine will mint. ⚠ 2⁵³ ms is the year 287396; nothing honest is near it.
pub use wisy_protocol::instant::MAX_INSTANT;

/// Every domain-separating string in the protocol, rendered over fixed inputs.
///
/// ⚡⚡ **The surface a fifth implementation is held to.** Takes nothing, cannot fail, and answers one
/// line per registry row rather than per operation — see [`wisy_protocol::conformance`].
pub use wisy_protocol::conformance::{catalog as conformance_catalog, CatalogEntry};

/// The signing-authority rule this build stamps on what a **device** signs.
///
/// ⚡ A host needs it in order to *report* which rule a record it is looking at was written under —
/// never in order to choose one. Nothing on this boundary takes it as an argument: the declaration
/// is a consequence of which kind of session signed, and a stamp a caller could pick would be a
/// claim about the rule rather than a fact about it.
pub use wisy_protocol::delegation::AUTHORITY_VERSION;

/// The whole compatibility statement: which declarations exist, who may have signed each, and what
/// an older reader does with it.
///
/// ⚡⚡ **Published as data so four clients cannot each paraphrase it differently.** Same argument as
/// [`conformance_catalog`] one layer up: a claim about interoperability that lives only in prose is
/// a claim nothing can be held to.
pub fn authority_compatibility() -> Vec<AuthorityCompatibilityRow> {
    wisy_protocol::delegation::AUTHORITY_COMPATIBILITY
        .iter()
        .map(|row| AuthorityCompatibilityRow {
            declared: row.declared,
            signers: row.signers.to_string(),
            older_reader: row.older_reader.to_string(),
            this_reader: row.this_reader.to_string(),
        })
        .collect()
}

/// One row of [`authority_compatibility`], in the shape a binding hands a host.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorityCompatibilityRow {
    /// What the artefact declares — absent when it declares nothing at all.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared: Option<u16>,
    /// Which keys may have signed it.
    pub signers: String,
    /// What a reader that predates the rule does with it.
    pub older_reader: String,
    /// What a reader implementing this build does with it.
    pub this_reader: String,
}
