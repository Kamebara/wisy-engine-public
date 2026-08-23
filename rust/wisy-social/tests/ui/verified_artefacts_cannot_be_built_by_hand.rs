//! None of the four verified artefacts can be written out as a literal.
//!
//! ⛔⛔ Each of these was a public-field struct in the first cut, so *verified* meant *somebody typed
//! it*. A policy naming the issuer whose word counts was satisfiable by writing that issuer's name
//! into a struct.

use wisy_protocol::authz::{EvidenceClaim, Scope, VerifiedClaim, VerifiedGrant, VerifiedRevocation};

fn main() {
    let _ = VerifiedClaim {
        id: "made-up".into(),
        kind: "membership".into(),
        issuer: "did:plc:the-one-that-counts".into(),
        subject: "did:plc:me".into(),
        scope: Scope::new(vec!["space"], Vec::<String>::new()),
        not_before: 0,
        not_after: u64::MAX,
    };

    let _ = VerifiedGrant {
        subject: "did:plc:me".into(),
        scope: Scope::new(vec!["space"], vec!["publish"]),
        not_before: 0,
        not_after: u64::MAX,
        id: "made-up".into(),
        remaining_depth: 9,
    };

    let _ = VerifiedRevocation {
        issuer: "did:plc:somebody-else".into(),
        target: "their-claim".into(),
        revoked_at: 0,
    };

    let _ = EvidenceClaim {
        kind: "membership".into(),
        issuer: "did:plc:the-one-that-counts".into(),
        scope: Scope::new(vec!["space"], Vec::<String>::new()),
    };
}
