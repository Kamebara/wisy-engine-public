# wisy-engine

The cryptographic engine behind Wisy. One Rust implementation of the protocol, compiled to every
platform we ship, so encryption behaves identically on the web, on mobile, in the CLI, and on the
backend.

## Why a single engine

Message security should not depend on which client you use. Rather than reimplement the protocol per
platform and hope the implementations stay in sync, the engine is written once in Rust and exposed
through thin bindings:

| Target        | Binding      | Consumed by            |
| ------------- | ------------ | ---------------------- |
| Web           | WebAssembly  | `wisy-web`             |
| iOS / Android | UniFFI       | `wisy-mobile`          |
| Node          | napi         | `wisy-core`, `wisy-cli`|

The bindings add no cryptography of their own. Every target is checked against the same Known-Answer
Test vectors, so a message sealed on one platform is decrypted identically on another.

## What it does

- Epoch-based broadcast encryption with forward secrecy — each membership change starts a new epoch.
- Hybrid key wrapping: ECDH on P-256 combined with ML-KEM (FIPS 203) for post-quantum protection.
- AES-256-GCM message sealing, HKDF-SHA256 derivation, Ed25519-signed epoch metadata.
- Admission gates and a signed member-set that defines who an epoch key is wrapped for.

## Key handling

Keys are generated, stored, and used inside the engine. Only ciphertext and signed public metadata
cross the boundary into a host application. Because raw key material never enters a host's
garbage-collected memory, the engine can erase it on drop — so "the key was wiped" is a claim we can
actually stand behind, not one the host has to take on faith.

## Layout

```
rust/
  wisy-crypto/     primitives (ECDH, AES-GCM, HKDF, SHA-256, Ed25519, ML-KEM)
  wisy-protocol/   epoch protocol, member-set, admission gates, message ratchet
  wisy-engine/     the public API every binding calls
bindings/
  wasm/            WebAssembly binding
  uniffi/          mobile binding
  node/            Node binding
tests/
  kat/             Known-Answer Test vectors
tools/
  probe-acceptance-rule.mjs   read-only: what the acceptance rule would refuse on a live network
```

A rule that refuses is a rule that can lock somebody out of a channel they are in, so a tightening is
measured against real repositories before it ships rather than after:

```
node tools/probe-acceptance-rule.mjs                              # defaults to the wisy network
WISY_PDS_URL=https://your.pds node tools/probe-acceptance-rule.mjs
```

## Status

Early development. The crate skeleton and protocol boundary are in place; primitives and bindings are
being ported from the reference TypeScript client.

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
