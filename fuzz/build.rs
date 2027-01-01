fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_VENDOR").as_deref() == Ok("apple") {
        // FuzzerExtFunctionsDlsym.cpp looks up the hook by name. Keep it through dead stripping.
        println!("cargo::rustc-link-arg-bins=-Wl,-u,_LLVMFuzzerInitialize");
    }
}
