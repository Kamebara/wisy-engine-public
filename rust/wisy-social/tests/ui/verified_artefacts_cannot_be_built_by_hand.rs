//! None of the verified artefacts can be written out as a literal.
//!
//! ⛔⛔ Each of these was a public-field struct in the first cut, so *verified* meant *somebody typed
//! it*. A policy naming the issuer whose word counts was satisfiable by writing that issuer's name
//! into a struct.
//!
//! ⓘ The types moved between crates this round — the ones bound to an account now live in
//! `wisy-social` — and the fields are private on both sides of the move.

#![allow(unreachable_code)]

use wisy_protocol::authz::{EvidenceClaim, Scope};
use wisy_social::{VerifiedClaim, VerifiedGrant, VerifiedRevocation};

fn main() {
    let _ = VerifiedClaim {
        checked: unimplemented!(),
        issuer_record_id: "made-up".into(),
    };

    let _ = VerifiedGrant {
        checked: unimplemented!(),
    };

    let _ = VerifiedRevocation {
        checked: unimplemented!(),
    };

    let _ = EvidenceClaim {
        kind: "membership".into(),
        issuer: "did:plc:the-one-that-counts".into(),
        scope: Scope::new(vec!["space"], Vec::<String>::new()),
    };
}
