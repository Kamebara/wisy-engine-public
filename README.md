# wisy-engine

The Rust engine behind [WISY NETWORK](https://wisy.network), an open beta for encrypted
channels using AT Protocol accounts. This repository contains the protocol implementation,
bindings and test vectors. The Web client runs the Engine in a dedicated worker on the user's
device. Servers can relay records and offer lookup hints without receiving channel keys.

This is the primary Engine repository. The initial import preserves the development history
and release tags, with private email addresses replaced and one obsolete attribution comment
edited. Commit IDs differ from those in earlier package metadata. The source tree at
[`4e2fd4c`](https://github.com/Kamebara/wisy-engine-public/commit/4e2fd4c3edcf51decd2faac00a08152424cae73c)
matches the source used for [WASM 0.14.0-rc.10](https://www.npmjs.com/package/@kamebara/wisy-engine-wasm/v/0.14.0-rc.10).

See [how WISY works](https://wisy.network/docs/getting-started) and
[what the beta supports](https://wisy.network/docs/public-beta).

## Why a single engine

Message security should not depend on which client you use. Rather than reimplement the protocol per
platform and hope the implementations stay in sync, the engine is written once in Rust and exposed
through thin bindings:

| Target        | Binding      | Consumed by            |
| ------------- | ------------ | ---------------------- |
| Web           | WebAssembly  | `wisy-web`             |
| iOS / Android | UniFFI       | `wisy-mobile`          |
| Node          | napi         | `wisy-core`, `wisy-cli`|

The bindings delegate cryptography to Rust. Each binding has its own release version and feature
coverage. Check the target API and conformance tests before assuming support for a new feature.

## What it does

- Epoch-based broadcast encryption and a per-device message ratchet. Changes to membership take
  effect on a verified epoch transition. They cannot retract data already received.
- Hybrid key wrapping: ECDH on P-256 combined with ML-KEM (FIPS 203) for post-quantum protection.
- AES-256-GCM message sealing, HKDF-SHA256 derivation, Ed25519-signed epoch metadata.
- Admission gates and a signed member-set that defines who an epoch key is wrapped for.

## Key handling

Treat the embedding client as a trusted endpoint. It handles plaintext and can explicitly export
recovery material. A compromised endpoint can disclose that data. Rust clears sensitive buffers
where possible. Copies in a browser or another host runtime may persist.

The WASM chat attachment adapter uses a fresh, dedicated draft per file and the existing v2
attachment format. The public blob contains authenticated ciphertext in 256 KiB chunks. The
private body contains the file's opening material and manifest. Keep it in the worker and put it
only inside a signed, encrypted channel message. Only release the verified file after all its
chunks open. The in-memory adapter accepts one nonempty file up to 8 MiB. Blob size, timing,
repository ownership and download requests can be visible to infrastructure.

## Layout

```
rust/
  wisy-crypto/     primitives (ECDH, AES-GCM, HKDF, SHA-256, Ed25519, ML-KEM)
  wisy-protocol/   epoch protocol, member-set, admission gates, message ratchet
  wisy-engine/     the public API every binding calls
  wisy-social/     social object verification and composition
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

Release candidates. Start with the Rust toolchain specified in `rust-toolchain.toml`.

```sh
cargo test --locked --all-features
cargo test --locked -p wisy-protocol --lib capsule
cd bindings/wasm
wasm-pack test --node
```

The binding tests require Node.js, wasm-pack and the wasm32-unknown-unknown target.
Passing tests are one form of evidence. No independent audit is claimed.
For reports about ordinary bugs include the binding version, platform and a minimal example
using synthetic data. Never include real recovery codes, QR images, private messages or tokens.

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
