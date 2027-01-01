package dev.rs_pass.autofill.fill

import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import dev.rs_pass.autofill.AccountFiles
import dev.rs_pass.autofill.LockedSuggestions
import dev.rs_pass.autofill.ProviderDiagnostics
import dev.rs_pass.autofill.ProviderStep
import dev.rs_pass.autofill.unlock.PendingSave
import dev.rs_pass.autofill.unlock.UnlockRequest
import dev.rs_pass.ffi.CredentialKind
import java.util.concurrent.Executors

/**
 * Classic Autofill framework (Android 8+): locked suggestions, fill after unlock, one-time
 * codes after unlock, and saving typed logins (Android 9+).
 */
class FillService : AutofillService() {
    private val worker = Executors.newSingleThreadExecutor()

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val current = request.fillContexts.last()
        val structure = current.structure
        if (structure.activityComponent.packageName == packageName) return callback.onSuccess(null)
        val focused = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) current.focusedId else null
        val fill = FillTarget.parse(structure, focused) ?: return callback.onSuccess(null)
        worker.execute {
            if (cancellationSignal.isCanceled) return@execute
            val response = try {
                val profile = AccountFiles(this).personalVaultId()
                val prior = request.clientState?.getString(FillDatasets.SAVE_PROFILE)
                val delayed = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && (prior == null || prior == profile)) {
                    DelayedLogin.forFill(request, fill)
                } else null
                if (profile != null && fill.permitted(WebFormTrust(this))) respond(fill, delayed, profile) else null
            } catch (e: Exception) {
                if (!cancellationSignal.isCanceled) {
                    val code = ProviderDiagnostics.record(this, ProviderStep.FILL, e)
                    if (code == null) callback.onSuccess(null) else callback.onFailure(code)
                }
                return@execute
            }
            if (!cancellationSignal.isCanceled) callback.onSuccess(response)
        }
    }

    /** The user accepted the system save offer: unlock, then save or update (shared rules). */
    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return callback.onSuccess()
        val profile = request.clientState?.getString(FillDatasets.SAVE_PROFILE) ?: return callback.onSuccess()
        worker.execute {
            try {
                val files = AccountFiles(this)
                if (files.personalVaultId() != profile) return@execute callback.onSuccess()
                val verified = DelayedLogin.submitted(request) { it.permitted(WebFormTrust(this)) }
                    ?: return@execute callback.onSuccess()
                val (fill, typed) = verified
                if (files.personalVaultId() != profile) return@execute callback.onSuccess()
                val login = PendingSave.Login(
                    fill.url, typed.username, typed.password, typed.needsConfirmation, fill.packageName, profile,
                )
                val id = PendingSave.put(login)
                try {
                    val unlock = UnlockRequest(UnlockRequest.Mode.Save, fill.target, saveId = id, profile = profile)
                    callback.onSuccess(unlock.pendingIntent(this, 0).intentSender)
                } catch (error: RuntimeException) {
                    PendingSave.clear(id)
                    throw error
                }
            } catch (error: Exception) {
                val code = ProviderDiagnostics.record(this, ProviderStep.SAVE_CHECK, error)
                if (code == null) callback.onSuccess() else callback.onFailure(code)
            }
        }
    }

    override fun onDestroy() {
        worker.shutdown()
        LockedSuggestions.drop()
        super.onDestroy()
    }

    /** The explicit code chooser can select unscoped items even without a matching login. */
    private fun respond(fill: FillTarget, delayed: DelayedLogin?, profile: String): FillResponse? {
        val suggestions = if (fill.passwordIds.isEmpty()) emptyList() else {
            LockedSuggestions.load(this, fill.target).orEmpty().filter { it.kind == CredentialKind.PASSWORD }
        }
        if (AccountFiles(this).personalVaultId() != profile) return null
        return FillDatasets.locked(this, fill, suggestions, delayed, profile)
    }
}
