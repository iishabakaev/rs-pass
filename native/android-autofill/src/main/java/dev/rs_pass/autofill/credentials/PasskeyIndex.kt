package dev.rs_pass.autofill.credentials

import android.content.Context
import dev.rs_pass.autofill.LockedSuggestions
import dev.rs_pass.autofill.ProviderDiagnostics
import dev.rs_pass.autofill.ProviderStep
import dev.rs_pass.autofill.keys.SuggestKey
import dev.rs_pass.ffi.UnlockedAccount

internal fun UnlockedAccount.refreshPasskeyIndex(context: Context) {
    runCatching {
        val key = SuggestKey(context).load() ?: return
        try {
            sealLockedIndex(key)
        } finally {
            key.fill(0)
        }
        LockedSuggestions.drop()
    }.onFailure { ProviderDiagnostics.record(context, ProviderStep.REFRESH_INDEX, it) }
}
