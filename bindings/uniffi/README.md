# wisy-engine-uniffi

UniFFI binding for the Wisy cryptographic engine — native mobile bindings (iOS + Android) for
`wisy-mobile`. A thin wrapper over `wisy-engine`: it adds no cryptography, only marshalling. Because it
compiles a native library, it needs a native build step (an EAS development build); it does not run
under Expo Go.

## Boundary

- The `Engine` object holds the native engine (identity key + held epoch keys) in native memory.
  Nothing but ciphertext, signatures, and public metadata crosses the FFI boundary; when the foreign
  object is released the native engine is dropped and its held keys are zeroized. UniFFI shares the
  object as a reference, so mutation goes through an internal non-poisoning mutex.
- UniFFI has no serde bridge, so compound values cross as **JSON strings** built from the engine's own
  serde DTOs — the exact types that feed the WASM and Node bindings, so all three marshal identical
  shapes with no duplicate structs. Byte fields cross as native `bytes` (`ByteArray` / `Data`) and
  `pos` as a native `u64` (`ULong` / `UInt64`). The foreign layer JSON-parses the compound values, the
  same way the web and Node consumers parse the WASM/napi returns.
- Every fallible call throws `WisyError` carrying a fixed, secret-free message. Malformed JSON is
  reported generically ("invalid parameters") — the offending input is never reflected back.

The Rust DTOs in `wisy_engine::types` are the source shape. Consumers layer their own typed wrappers
(TypeScript over the React Native bridge, or typed Swift/Kotlin) over this JSON surface.

## Build

The pure crate builds the mobile library (no extra feature):

```
cargo build -p wisy-uniffi --release   # cdylib (Android) + staticlib (iOS)
cargo test  -p wisy-uniffi             # native round-trip tests (no mobile toolchain needed)
```

Generate the foreign bindings from the compiled library (library mode; the `cli` feature builds the
`uniffi-bindgen` driver):

```
cargo run --features cli --bin uniffi-bindgen -- \
  generate --library target/debug/libwisy_uniffi.<so|dylib|dll> \
  --language kotlin --language swift --out-dir out
```

`out/` is git-ignored. Packaging the `.so`/`.xcframework` and wiring the generated Swift/Kotlin into
`wisy-mobile` is a mobile-build concern handled in that repo.

Key generation uses the OS randomness source on the host platform — no special build flag. The release
profile aborts on panic; the engine is fail-closed and returns a `Result` on every input-driven path,
so a panic only reaches a debug build (where UniFFI turns it into a foreign exception).
