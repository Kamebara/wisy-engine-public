# Known-Answer Test vectors

Fixed input/output vectors that pin the protocol. Every binding target must reproduce these
byte-for-byte, which is how we guarantee that web, mobile, CLI, and backend all speak the same
protocol.

These replace the old cross-client conformance tests. The protocol starts clean at version 4, so the
vectors here describe v4 only — there is no backward-compatibility surface to cover.

## What's here

- `vectors.json` — the committed vectors, generated from the **reference client**
  (`WEB/src/engine/cryptoPrimitives.ts`, WebCrypto only). Byte fields are lowercase hex. Do not
  hand-edit — regenerate (below). `.gitattributes` pins this tree to LF so the bytes never shift.
- `generate.mts` — the generator. It runs the actual reference functions on fixed inputs and writes
  `vectors.json`, so the vectors are the reference client's real output, not a re-derivation.

The Rust engine asserts these in `rust/wisy-protocol/tests/kat.rs` (embedded with `include_str!`, so
editing a vector recompiles the test). It runs as part of `cargo test`.

## Coverage

Landed — the deterministic, keypair-free surface:

- **Crockford base32** (the Shadow-Seal readable encoding).
- **channel-ref / invitee-ref / channel-tag** — the three opaque, domain-bound references (HKDF
  composition + base64url encoding).
- **ML-KEM independent seed (v2)** — `HKDF(rootSeed, "", "…|v2|mlkem768-independent-seed")[0..64]`.

Still to add (need real keypairs / captured IVs):

- **Identity keygen** — ML-KEM-768 (`@noble`) and Ed25519 (`tweetnacl`) public keys from a scalar, the
  four fingerprints, and the Shadow Seal. This is the highest-value cross-implementation check
  (`@noble` / `tweetnacl` vs RustCrypto).
- **Member set** — sorted snapshot + hash over real member public keys.
- **AEAD paths** — message v2 seal/open and the epoch-ref / passphrase envelopes, pinned with fixed IVs.

## Regenerate

Node ≥ 22 (uses native type-stripping and WebCrypto; no install needed — the reference module imports
nothing but WebCrypto globals):

```
node --experimental-strip-types tests/kat/generate.mts
```
