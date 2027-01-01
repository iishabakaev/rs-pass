package dev.rs_pass.autofill.credentials

import android.content.Context
import android.os.SystemClock
import androidx.core.graphics.drawable.toBitmap
import androidx.credentials.providerevents.ProviderEventsManager
import androidx.credentials.providerevents.transfer.ClearExportRequest
import androidx.credentials.providerevents.transfer.CredentialTypes
import androidx.credentials.providerevents.transfer.ExportEntry
import androidx.credentials.providerevents.transfer.RegisterExportRequest
import dev.rs_pass.autofill.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.UUID

internal const val PUBLIC_KEY_CREDENTIAL = CredentialTypes.CREDENTIAL_TYPE_PUBLIC_KEY

internal object ExchangeOffer {
    private val operations = Mutex()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var offer: Offer? = null
    private const val LIFETIME = 120_000L

    private data class Offer(val id: String, val expires: Long)

    suspend fun register(context: Context) = operations.withLock {
        val app = context.applicationContext
        val manager = ProviderEventsManager.create(app)
        val entry = ExportEntry(
            UUID.randomUUID().toString(),
            app.getString(R.string.personal_vault),
            "rs-pass",
            checkNotNull(app.packageManager.getApplicationIcon(app.packageName)).toBitmap(32, 32),
            setOf(PUBLIC_KEY_CREDENTIAL),
        )
        manager.registerExport(RegisterExportRequest.create(app, listOf(entry)))
        val registered = Offer(entry.id, SystemClock.elapsedRealtime() + LIFETIME)
        offer = registered
        scope.launch {
            delay(LIFETIME)
            operations.withLock {
                if (offer == registered) clear(manager)
            }
        }
    }

    suspend fun claim(context: Context, id: String): Long? = operations.withLock {
        val registered = offer ?: return@withLock null
        if (registered.id != id || !deviceUnlocked(context) ||
            SystemClock.elapsedRealtime() >= registered.expires) return@withLock null
        clear(ProviderEventsManager.create(context.applicationContext))
        registered.expires
    }

    private fun clear(manager: ProviderEventsManager) {
        offer = null
        // Clear the registry even when the originating activity closes mid-transfer.
        // Serialize with a new offer so a delayed clear cannot remove it.
        scope.launch {
            operations.withLock {
                if (offer == null) runCatching { manager.clearExport(ClearExportRequest()) }
            }
        }
    }
}
