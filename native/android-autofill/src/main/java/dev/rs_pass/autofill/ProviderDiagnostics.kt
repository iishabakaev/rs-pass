package dev.rs_pass.autofill

import android.content.Context
import android.os.OperationCanceledException
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.util.Log
import dev.rs_pass.autofill.keys.BiometricCancelledException
import dev.rs_pass.autofill.keys.BiometricNotRecognizedException
import dev.rs_pass.autofill.keys.BiometricSystemException
import dev.rs_pass.autofill.keys.KeyInvalidatedException
import dev.rs_pass.ffi.FfiException
import dev.rs_pass.ffi.autofillFailureCode
import dev.rs_pass.ffi.recordAutofillFailure
import org.json.JSONException
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.UnrecoverableKeyException
import java.util.concurrent.CancellationException
import javax.crypto.AEADBadTagException

internal enum class ProviderStep {
    VAULT_FILES, LOCKED_SUGGESTIONS, SUGGESTIONS, ONE_TIME_CODES, KEYCHAIN,
    FILL, SAVE_CHECK, SAVE_LOGIN, BIOMETRIC_UNLOCK, PASSWORD_UNLOCK, CREDENTIALS,
    REFRESH_INDEX,
    PASSKEY_PLACE, PASSKEY_CREATE,
}

/** Only fixed categories cross the diagnostic boundary; exception text stays in the process. */
internal object ProviderDiagnostics {
    fun record(context: Context, step: ProviderStep, error: Throwable): String? {
        if (error is RecordedFailure) return error.code
        if (cancelled(error)) return null
        val cause = cause(error)
        val status = (error as? BiometricSystemException)?.status
        val code = autofillFailureCode("ANDROID", step.name, cause, status)
        code?.let { Log.e("rs-pass-autofill", it) }
        runCatching {
            recordAutofillFailure(
                AccountFiles(context).dataDir,
                "ANDROID",
                step.name,
                cause,
                status,
            )
        }
        return code
    }

    /** A nested failure reaches the existing error handler without recording it twice. */
    fun <T> capture(context: Context, step: ProviderStep, work: () -> T): T = try {
        work()
    } catch (error: Exception) {
        if (error is RecordedFailure || cancelled(error)) throw error
        throw RecordedFailure(step, record(context, step, error), error)
    }

    fun cancelled(error: Throwable): Boolean = error is BiometricCancelledException ||
        error is OperationCanceledException || error is CancellationException

    private fun cause(error: Throwable): String = when (error) {
        is FfiException.WrongKey, is AEADBadTagException -> "WRONG_KEY"
        is FfiException.NotFound -> "NOT_FOUND"
        is FfiException.NoMatch -> "NO_MATCH"
        is FfiException.Invalid, is JSONException, is IllegalArgumentException,
        is IllegalStateException -> "INVALID"
        is FfiException.Storage, is IOException -> "STORAGE"
        is KeyInvalidatedException, is KeyPermanentlyInvalidatedException,
        is UnrecoverableKeyException -> "INVALIDATED"
        is BiometricNotRecognizedException -> "NOT_RECOGNIZED"
        is BiometricSystemException, is GeneralSecurityException, is SecurityException -> "OS"
        else -> "OTHER"
    }

    private class RecordedFailure(
        val step: ProviderStep,
        val code: String?,
        cause: Throwable,
    ) : RuntimeException(null, cause)
}
