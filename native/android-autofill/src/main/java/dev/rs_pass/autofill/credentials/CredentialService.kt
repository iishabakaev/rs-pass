package dev.rs_pass.autofill.credentials

import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialNoCreateOptionException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import dev.rs_pass.autofill.LockedSuggestions
import dev.rs_pass.autofill.AccountFiles
import dev.rs_pass.autofill.ProviderDiagnostics
import dev.rs_pass.autofill.ProviderStep
import dev.rs_pass.autofill.unlock.UnlockRequest
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.Executors

/** Credential Manager provider (Android 14+): locked password and passkey entries. */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class CredentialService : CredentialProviderService() {
    private val worker = Executors.newSingleThreadExecutor()

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val app = request.callingAppInfo
        if (app == null || app.packageName == packageName) {
            return callback.onResult(BeginGetCredentialResponse())
        }
        worker.execute {
            if (cancellationSignal.isCanceled) return@execute
            try {
                val response = CredentialEntries(this).response(request, app)
                if (!cancellationSignal.isCanceled) callback.onResult(response)
            } catch (e: Exception) {
                if (cancellationSignal.isCanceled) return@execute
                val code = ProviderDiagnostics.record(this, ProviderStep.CREDENTIALS, e)
                callback.onError(
                    if (ProviderDiagnostics.cancelled(e)) GetCredentialCancellationException()
                    else GetCredentialUnknownException(code),
                )
            }
        }
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        worker.execute {
            if (cancellationSignal.isCanceled) return@execute
            try {
                val response = createResponse(request)
                if (cancellationSignal.isCanceled) return@execute
                if (response == null) callback.onError(CreateCredentialNoCreateOptionException())
                else callback.onResult(response)
            } catch (error: Exception) {
                if (cancellationSignal.isCanceled) return@execute
                val code = ProviderDiagnostics.record(this, ProviderStep.PASSKEY_PLACE, error)
                callback.onError(CreateCredentialUnknownException(code))
            }
        }
    }

    private fun createResponse(request: BeginCreateCredentialRequest): BeginCreateCredentialResponse? {
        if (request !is BeginCreatePublicKeyCredentialRequest) return null
        val app = request.callingAppInfo ?: return null
        if (app.packageName == packageName) return null
        val profile = AccountFiles(this).personalVaultId() ?: return null
        val caller = PasskeyCaller.resolve(this, app, JSONObject(request.requestJson), true, request.clientDataHash)
            ?: return null
        PasskeyCreateRequest(request.requestJson, caller)
        val intent = UnlockRequest(UnlockRequest.Mode.CreatePasskey, caller.target, rpId = caller.rpId, profile = profile)
            .pendingIntent(this, createRequestCodes.incrementAndGet())
        return BeginCreateCredentialResponse(listOf(CreateEntry("rs-pass", intent)))
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        ProviderEventsDev.clear()
        callback.onResult(null)
    }

    override fun onDestroy() {
        worker.shutdown()
        LockedSuggestions.drop()
        super.onDestroy()
    }

    private companion object {
        val createRequestCodes = AtomicInteger(10_000)
    }
}
