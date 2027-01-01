package dev.rs_pass.autofill.credentials

import android.app.KeyguardManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import androidx.annotation.RequiresApi
import androidx.core.content.ContextCompat
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import dev.rs_pass.autofill.ProviderDiagnostics
import dev.rs_pass.autofill.ProviderStep
import dev.rs_pass.autofill.unlock.UnlockRequest
import dev.rs_pass.ffi.Target
import dev.rs_pass.ffi.UnlockedAccount
import java.security.MessageDigest

internal const val PROVIDER_EVENTS_DEV = true

internal fun deviceUnlocked(context: Context): Boolean =
    context.getSystemService(PowerManager::class.java).isInteractive &&
        !context.getSystemService(KeyguardManager::class.java).isDeviceLocked

internal object ProviderEventsDev {
    private const val LIFETIME_MS = 120_000L
    private val main = Handler(Looper.getMainLooper())
    private var observing = false
    private var current: Fill? = null

    class Fill(
        val account: UnlockedAccount,
        val vaultId: String,
        val itemId: String,
        val target: Target,
        val app: String,
        val signers: Set<String>,
        val expires: Long,
    ) : AutoCloseable {
        override fun close() = account.close()
    }

    fun retain(context: Context, intent: Intent, request: UnlockRequest, account: UnlockedAccount): Boolean {
        if (Build.VERSION.SDK_INT < 34) return false
        return runCatching { replace { eligibleFill(context.applicationContext, intent, request, account) } }
            .onFailure { ProviderDiagnostics.record(context, ProviderStep.CREDENTIALS, it) }
            .getOrDefault(false)
    }

    @RequiresApi(34)
    private fun eligibleFill(
        context: Context, intent: Intent, request: UnlockRequest, account: UnlockedAccount,
    ): Fill? {
        if (!deviceUnlocked(context) || !UpgradeNotice.available(context)) return null
        val caller = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)?.callingAppInfo ?: return null
        val signers = signers(caller)
        if (signers.isEmpty()) return null
        if (!observing) {
            val receiver = object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) = clear()
            }
            ContextCompat.registerReceiver(
                context, receiver, IntentFilter(Intent.ACTION_SCREEN_OFF), ContextCompat.RECEIVER_NOT_EXPORTED,
            )
            observing = true
        }
        account.retainVault(request.vaultId)
        return Fill(
            account, request.vaultId, request.itemId, request.target,
            caller.packageName, signers, SystemClock.elapsedRealtime() + LIFETIME_MS,
        )
    }

    @Synchronized
    internal fun replace(eligibleFill: () -> Fill?): Boolean {
        clear()
        val fill = eligibleFill() ?: return false
        // Until expiry is scheduled the caller still owns this account.
        if (!main.postDelayed({ expire(fill) }, LIFETIME_MS)) return false
        current = fill
        return true
    }

    @Synchronized
    @RequiresApi(34)
    fun take(context: Context, app: CallingAppInfo, target: Target): Fill? {
        val fill = current ?: return null
        if (!deviceUnlocked(context) || SystemClock.elapsedRealtime() >= fill.expires) {
            clear()
            return null
        }
        if (fill.target != target || fill.app != app.packageName || fill.signers != signers(app)) return null
        current = null
        return fill
    }

    @Synchronized
    private fun expire(fill: Fill) {
        if (current === fill) clear()
    }

    @Synchronized
    fun clear() {
        val previous = current
        current = null
        previous?.close()
    }

    @RequiresApi(34)
    private fun signers(app: CallingAppInfo): Set<String> = app.signingInfo.apkContentsSigners.orEmpty()
        .mapTo(mutableSetOf()) { certificate ->
            PasskeyRequest.encode(MessageDigest.getInstance("SHA-256").digest(certificate.toByteArray()))
        }
}
