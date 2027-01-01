package dev.rs_pass.autofill.unlock

import android.app.AlertDialog
import android.app.KeyguardManager
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import androidx.fragment.app.FragmentActivity
import dev.rs_pass.autofill.AccountFiles
import dev.rs_pass.autofill.ProviderDiagnostics
import dev.rs_pass.autofill.ProviderStep
import dev.rs_pass.autofill.R
import dev.rs_pass.autofill.keys.BiometricNotRecognizedException
import dev.rs_pass.autofill.keys.BiometricKeys
import dev.rs_pass.autofill.keys.authenticate
import dev.rs_pass.ffi.UnlockedAccount
import dev.rs_pass.ffi.biometricUnlockAllowed
import dev.rs_pass.ffi.biometricUnlockFailed
import java.util.concurrent.CancellationException
import java.util.concurrent.Executors

/**
 * Opens the account for the unlock activity: biometric KEK when the app stored one for the
 * personal vault and the app's policy allows it ([biometricUnlockAllowed]: 14 days without unlock,
 * failures, password reminder; both unlocks count), else master password + stored Secret Key
 * (Argon2, off the main thread).
 * Results arrive on the main thread.
 */
class AccountUnlock(private val activity: FragmentActivity, private val profile: String?) {
    val files = AccountFiles(activity)
    private val main = Handler(Looper.getMainLooper())
    private val biometricKeys = BiometricKeys(activity)
    private val queue = RequestWork(Executors.newSingleThreadExecutor()) { main.post(it) }
    private val policy = BiometricPolicy(
        files::personalVaultId, { biometricUnlockAllowed(files.dataDir, it) },
        { biometricUnlockFailed(files.dataDir, it) },
    )
    private var held: UnlockedAccount? = null
    private var dialog: AlertDialog? = null
    val active: Boolean get() = queue.active && !activity.isFinishing && !activity.isDestroyed

    fun show(next: AlertDialog) {
        if (!active) return
        dialog = next
        next.show()
    }

    fun stop() {
        val account = held
        held = null
        queue.stop { account?.close() }
        dialog?.dismiss()
        dialog = null
    }

    /** The upgrade slot has taken ownership of this successful fill. */
    fun transfer() {
        held = null
    }

    fun release() {
        held?.close()
        held = null
    }

    fun requireActive() {
        if (!active || !activity.getSystemService(PowerManager::class.java).isInteractive ||
            activity.getSystemService(KeyguardManager::class.java).isDeviceLocked) throw CancellationException()
    }

    fun beginWrite() {
        requireActive()
        queue.beginWrite()
    }

    /** Vault id with a biometric KEK, read off the main thread. */
    fun biometricVault(done: (String?) -> Unit) =
        background<String?>({ done(it.getOrNull()) }) {
            val id = ProviderDiagnostics.capture(activity, ProviderStep.VAULT_FILES) {
                files.personalVaultId()?.takeIf { profile == null || profile == it }
            }
            id?.takeIf {
                runCatching { policy.permits(it) }
                    .onFailure { error ->
                        ProviderDiagnostics.record(activity, ProviderStep.BIOMETRIC_UNLOCK, error)
                    }.getOrDefault(false) &&
                    ProviderDiagnostics.capture(activity, ProviderStep.KEYCHAIN) { biometricKeys.exists(it) }
            }
        }

    fun withBiometrics(vaultId: String, done: (Result<UnlockedAccount>) -> Unit) {
        background({ result ->
            val cipher = result.getOrElse { return@background done(Result.failure(it)) }
            activity.authenticate(activity.getString(R.string.biometric_unlock_title), cipher) { auth ->
                if (!active) return@authenticate
                open(done) {
                    val authorized = auth.getOrElse { error ->
                        if (error is BiometricNotRecognizedException) {
                            try {
                                policy.recordFailure(vaultId)
                            } catch (required: MasterPasswordRequired) {
                                ProviderDiagnostics.record(activity, ProviderStep.BIOMETRIC_UNLOCK, error)
                                throw required
                            }
                        } else {
                            policy.requireAllowed(vaultId)
                        }
                        throw error
                    }
                    policy.requireAllowed(vaultId)
                    val kek = biometricKeys.open(vaultId, authorized)
                    try {
                        requireActive()
                        policy.requireAllowed(vaultId)
                        UnlockedAccount.withKek(files.dataDir, kek)
                    } finally {
                        kek.fill(0)
                    }
                }
            }
        }) {
            policy.requireAllowed(vaultId)
            biometricKeys.decryptor(vaultId)
        }
    }

    fun withPassword(password: String, done: (Result<UnlockedAccount>) -> Unit) =
        open(done) { UnlockedAccount.withPassword(files.dataDir, files.keyDir, password) }

    private fun open(done: (Result<UnlockedAccount>) -> Unit, work: () -> UnlockedAccount) {
        queue.submit({ result ->
            if (!active || held != null) {
                result.getOrNull()?.close()
                return@submit
            }
            held = result.getOrNull()
            done(result)
        }, UnlockedAccount::close) {
            requireActive()
            if (profile != null && files.personalVaultId() != profile) throw CancellationException()
            val account = work()
            if (profile != null && account.personalVaultId() != profile) {
                account.close()
                throw CancellationException()
            }
            account
        }
    }

    fun <T> background(done: (Result<T>) -> Unit, work: () -> T) {
        queue.submit({ if (active) done(it) }, work = work)
    }
}
