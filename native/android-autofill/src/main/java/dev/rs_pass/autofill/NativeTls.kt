package dev.rs_pass.autofill

import android.content.Context

/** JNI init of rustls-platform-verifier in the app library (src-tauri/src/mobile/tls.rs). */
object NativeTls {
    @JvmStatic
    external fun init(context: Context)
}
