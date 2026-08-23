//! The protocol's own walk answers, and its answer is not an authority.
//!
//! ⛔⛔ **This is the seam that was open until this round.** `wisy_protocol::verify_space_authority`
//! was public, took a `FounderLineage::Resolved(&[FounderIdentityStep { .. }])` whose fields any
//! caller writes, and returned the very type `wisy-social` accepted as its root. So a caller holding a
//! retired founder key minted a successor, signed both halves of a transition, typed the lineage that
//! makes it settle, and became the current authority — with no identity record ever read.
//!
//! ⓘ The walk still exists and still answers. What it returns is a `SpaceAuthorityCandidate`, and
//! `VerifiedAuthority::of` takes `wisy_engine::EngineSpaceAuthority`, whose one producer verifies
//! identity records first.

// ⓘ The placeholder below is a value the test never reaches; the warning it would otherwise pin into
// the expected output is noise a rustc upgrade would churn.
#![allow(unreachable_code)]

use wisy_protocol::founding::{space_authority_candidate, FounderIdentityStep, FounderLineage};
use wisy_social::VerifiedAuthority;

fn main() {
    let line = [FounderIdentityStep {
        identity_fp: "fp-whatever".into(),
        signing_public: [0u8; 32],
    }];
    let genesis: wisy_protocol::space::SpaceGenesis = unimplemented!();
    let candidate =
        space_authority_candidate(&genesis, &[], FounderLineage::Resolved(&line), None).unwrap();

    let _ = VerifiedAuthority::of(&candidate);
}
