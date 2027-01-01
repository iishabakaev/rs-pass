package dev.rs_pass.autofill.credentials

import android.content.Context
import android.content.Intent
import dev.rs_pass.autofill.unlock.UnlockRequest
import dev.rs_pass.ffi.UnlockedAccount

internal const val PROVIDER_EVENTS_DEV = false

@Suppress("UNUSED_PARAMETER")
internal object ProviderEventsDev {
    fun retain(context: Context, intent: Intent, request: UnlockRequest, account: UnlockedAccount): Boolean = false
    fun clear() = Unit
}
