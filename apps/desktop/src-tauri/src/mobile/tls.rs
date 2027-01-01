//! Android trust store for `rustls-platform-verifier` (server sync, breach check): its JNI init,
//! called once by `NativeTls.init` from `MainActivity.onCreate` before any request
//! (`docs/tech/mobile.md` § Layout).

use jni::JNIEnv;
use jni::objects::{JClass, JObject};

/// `static void dev.rs_pass.autofill.NativeTls.init(Context)`.
#[expect(
    unsafe_code,
    reason = "JNI entry point needs an exported, unmangled symbol"
)]
// SAFETY:
// Operation: `export_name` attribute. Required contract (Reference, "export_name" attribute):
// no other symbol of this name exists in the final linked artifact.
// Evidence: the name is the JNI mangling of `dev.rs_pass.autofill.NativeTls.init`, a class in this
// project's own package (native/android-autofill); it is defined only here, and no dependency
// exports symbols under `Java_dev_rs_1pass_`. ABI: the JVM calls JNI functions with the platform
// "system" ABI and arguments (JNIEnv*, jclass, jobject); `JNIEnv`, `JClass` and `JObject` are the
// `jni` crate's documented `extern "system"` parameter types for exactly these (DEPENDENCY LEMMA,
// jni 0.21 `JNIEnv`/`JObject` docs). A panic cannot unwind into the JVM: `extern "system"` is a
// non-unwinding ABI, so a panic aborts.
#[unsafe(export_name = "Java_dev_rs_1pass_autofill_NativeTls_init")]
extern "system" fn native_tls_init(mut env: JNIEnv, _class: JClass, context: JObject) {
    if rustls_platform_verifier::android::init_with_env(&mut env, context).is_err() {
        let _ = crate::error::CommandError::with_cause(
            crate::error::ErrorCode::Internal,
            rs_pass_diagnostics::Cause::named("TLS", "INIT"),
        )
        .at(rs_pass_diagnostics::Step::Settings);
    }
}
