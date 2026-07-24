# Known-Answer Test vectors

Fixed input/output vectors that pin the protocol. Every binding target must reproduce these
byte-for-byte, which is how we guarantee that web, mobile, CLI, and backend all speak the same
protocol.

These replace the old cross-client conformance tests. The protocol starts clean at version 4, so the
vectors here describe v4 only — there is no backward-compatibility surface to cover.

Vectors are added as each protocol area lands (identity derivation, epoch wrap/unwrap, member-set
hashing, message sealing).
