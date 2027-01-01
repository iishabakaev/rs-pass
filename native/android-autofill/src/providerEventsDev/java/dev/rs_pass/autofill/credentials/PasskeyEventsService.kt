package dev.rs_pass.autofill.credentials

import android.content.Intent
import android.os.CancellationSignal
import android.os.IBinder
import android.os.SystemClock
import androidx.annotation.RequiresApi
import androidx.core.os.OutcomeReceiverCompat
import androidx.credentials.CreateCredentialResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialNoCreateOptionException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.provider.ProviderCreateCredentialRequest
import androidx.credentials.providerevents.CredentialEventsProvider
import androidx.credentials.providerevents.service.CredentialProviderEventsService
import dev.rs_pass.autofill.ProviderDiagnostics
import dev.rs_pass.autofill.ProviderStep
import dev.rs_pass.ffi.FfiException
import org.json.JSONObject
import java.util.concurrent.Executors

@RequiresApi(34)
class PasskeyEventsService : CredentialProviderEventsService() {
    private val worker = Executors.newSingleThreadExecutor()

    override fun onBind(intent: Intent?): IBinder? {
        val transport = runCatching {
            intent?.getStringExtra(CredentialEventsProvider.EVENTS_SERVICE_PROVIDER_KEY)
        }.getOrNull()
        if (transport != PLAY_SERVICES_TRANSPORT) return null
        // The AndroidX adapter authenticates the Play services UID on each binder transaction.
        return super.onBind(intent)
    }

    override fun onCreateCredentialRequest(
        request: ProviderCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiverCompat<CreateCredentialResponse, CreateCredentialException>,
    ) {
        worker.execute {
            val response = try {
                create(request, cancellationSignal)
            } catch (error: CreateCredentialException) {
                return@execute callback.onError(error)
            } catch (_: FfiException.NoMatch) {
                return@execute callback.onError(CreateCredentialNoCreateOptionException())
            } catch (error: Exception) {
                val code = ProviderDiagnostics.record(this, ProviderStep.PASSKEY_CREATE, error)
                return@execute callback.onError(CreateCredentialUnknownException(code))
            }
            callback.onResult(response)
        }
    }

    private fun create(
        request: ProviderCreateCredentialRequest, cancellation: CancellationSignal,
    ): CreateCredentialResponse {
        if (cancellation.isCanceled) throw CreateCredentialCancellationException()
        val options = request.callingRequest as? CreatePublicKeyCredentialRequest
        val app = request.callingAppInfo
        if (options?.isConditional != true || app.packageName == packageName || !UpgradeNotice.available(this)) {
            throw CreateCredentialNoCreateOptionException()
        }
        val caller = PasskeyCaller.resolve(this, app, JSONObject(options.requestJson), true, options.clientDataHash)
            ?: throw CreateCredentialNoCreateOptionException()
        val passkey = PasskeyCreateRequest(options.requestJson, caller)
        if (passkey.creation.userVerificationRequired) throw CreateCredentialNoCreateOptionException()
        val fill = ProviderEventsDev.take(this, app, caller.target) ?: throw CreateCredentialNoCreateOptionException()
        return fill.use {
            if (!deviceUnlocked(this) || cancellation.isCanceled || SystemClock.elapsedRealtime() >= fill.expires) {
                throw CreateCredentialCancellationException()
            }
            val registration = fill.account.passkeyUpgrade(passkey.creation, fill.vaultId, fill.itemId)
            runCatching { UpgradeNotice.post(this) }
                .onFailure { ProviderDiagnostics.record(this, ProviderStep.PASSKEY_CREATE, it) }
            fill.account.refreshPasskeyIndex(this)
            passkey.response(registration)
        }
    }

    override fun onDestroy() {
        worker.shutdown()
        super.onDestroy()
    }

    private companion object {
        const val PLAY_SERVICES_TRANSPORT =
            "androidx.credentials.providerevents.playservices.CredentialEventsProviderPlayServices"
    }
}
