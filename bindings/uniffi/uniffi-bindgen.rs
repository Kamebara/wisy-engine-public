//! Library-mode bindgen entry point. Generates the foreign (Swift / Kotlin) bindings from the
//! compiled `wisy-uniffi` library. Built only with the `cli` feature.
fn main() {
    uniffi::uniffi_bindgen_main()
}
