package dev.rs_pass.autofill

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.core.content.ContextCompat
import dev.rs_pass.autofill.keys.SuggestKey
import dev.rs_pass.ffi.LockedAccount
import dev.rs_pass.ffi.Suggestion
import dev.rs_pass.ffi.Target
import java.io.File

/**
 * Suggestions from the locked index (index tiers only), ranked in Rust. One [LockedAccount] per
 * process, reopened only when its files changed; dropped when the screen turns off, when the
 * suggest key is unreadable (device locked) and when a provider service is destroyed, so the
 * decrypted index never outlives the device unlock.
 */
object LockedSuggestions {
    private var account: LockedAccount? = null
    private var receiver: BroadcastReceiver? = null

    /** Null without a readable locked index ("Suggest while locked" off, device locked). */
    @Synchronized
    fun load(context: Context, target: Target): List<Suggestion>? =
        ProviderDiagnostics.capture(context, ProviderStep.LOCKED_SUGGESTIONS) {
            val files = AccountFiles(context)
            val indexes = File(files.dataDir, "locked").listFiles { f -> f.name.endsWith(".index") }
            val key = if (indexes.isNullOrEmpty()) null else SuggestKey(context).load()
            if (key == null) {
                drop()
                return@capture null
            }
            try {
                val current = account?.takeUnless { it.stale() } ?: reopen(context, files, key)
                current.suggestions(target)
            } finally {
                key.fill(0)
            }
        }

    /** A pending dataset may outlive the setting or its vault's sealed index. */
    fun available(context: Context, vaultId: String): Boolean {
        val id = java.util.UUID.fromString(vaultId)
        if (!File(AccountFiles(context).dataDir, "locked/$id.index").isFile) return false
        val key = SuggestKey(context).load() ?: return false
        key.fill(0)
        return true
    }

    /** Forget the open locked view (screen off, service destroyed). */
    @Synchronized
    fun drop() {
        account?.close()
        account = null
    }

    private fun reopen(context: Context, files: AccountFiles, key: ByteArray): LockedAccount {
        drop()
        watchScreenOff(context.applicationContext)
        return LockedAccount.open(files.dataDir, key).also { account = it }
    }

    private fun watchScreenOff(app: Context) {
        if (receiver != null) return
        val screenOff = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) = drop()
        }
        val filter = IntentFilter(Intent.ACTION_SCREEN_OFF)
        ContextCompat.registerReceiver(app, screenOff, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        receiver = screenOff
    }
}
