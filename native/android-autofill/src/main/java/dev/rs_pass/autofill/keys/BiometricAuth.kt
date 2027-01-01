package dev.rs_pass.autofill.keys

import android.content.Context
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import javax.crypto.Cipher

/** The user dismissed the prompt; the plugin rejects with this text. */
class BiometricCancelledException : Exception("cancelled")

/** Locked out after too many misses: a failed check of the unlock policy (plugin text). */
class BiometricNotRecognizedException(val status: Int? = null) : Exception("not recognized")

/** OS status for provider diagnostics; the OS error text is never retained. */
class BiometricSystemException(val status: Int) : Exception("biometric error $status")

/** Strong biometrics enrolled (implies a device passcode). */
fun biometricAvailable(context: Context): Boolean =
    BiometricManager.from(context).canAuthenticate(BIOMETRIC_STRONG) ==
        BiometricManager.BIOMETRIC_SUCCESS

/** Shows `BiometricPrompt` bound to `cipher`; `done` runs on the main thread. */
fun FragmentActivity.authenticate(title: String, cipher: Cipher, done: (Result<Cipher>) -> Unit) {
    runOnUiThread {
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                val authorized = result.cryptoObject?.cipher
                done(
                    if (authorized != null) Result.success(authorized)
                    else Result.failure(IllegalStateException("no cipher")),
                )
            }

            override fun onAuthenticationError(code: Int, message: CharSequence) {
                val cancelled = code == BiometricPrompt.ERROR_USER_CANCELED ||
                    code == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
                    code == BiometricPrompt.ERROR_CANCELED
                val lockedOut = code == BiometricPrompt.ERROR_LOCKOUT ||
                    code == BiometricPrompt.ERROR_LOCKOUT_PERMANENT
                done(
                    Result.failure(
                        when {
                            cancelled -> BiometricCancelledException()
                            lockedOut -> BiometricNotRecognizedException(code)
                            else -> BiometricSystemException(code)
                        },
                    ),
                )
            }
        }
        try {
            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setNegativeButtonText(getString(android.R.string.cancel))
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .build()
            BiometricPrompt(this, ContextCompat.getMainExecutor(this), callback)
                .authenticate(info, BiometricPrompt.CryptoObject(cipher))
        } catch (error: Exception) {
            done(Result.failure(error))
        }
    }
}
