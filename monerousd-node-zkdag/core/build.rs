// The node core's build script: the `test-hooks` feature is how the node's TESTS get this crate's `#[cfg(test)]` hooks
// (the ledger crate's own technique, ledger/build.rs). `cargo build --release` never turns it on.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg(kani)");
    if std::env::var_os("CARGO_FEATURE_TEST_HOOKS").is_some() {
        println!("cargo:rustc-cfg=test");
    }
}
