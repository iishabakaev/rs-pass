package dev.rs_pass.autofill.credentials

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.provider.PendingIntentHandler
import dev.rs_pass.autofill.ProviderDiagnostics
import dev.rs_pass.autofill.ProviderStep
import dev.rs_pass.autofill.R
import dev.rs_pass.autofill.unlock.AccountUnlock
import dev.rs_pass.autofill.unlock.UnlockActivity
import dev.rs_pass.autofill.unlock.UnlockRequest
import dev.rs_pass.autofill.unlock.chooseVault
import dev.rs_pass.autofill.unlock.label
import dev.rs_pass.ffi.PasskeyPlace
import dev.rs_pass.ffi.SaveVault
import dev.rs_pass.ffi.UnlockedAccount

/** Interactive registration, holding the unlocked account only until the request ends. */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
internal class CreatePasskey(
    private val activity: UnlockActivity,
    private val unlock: AccountUnlock,
    private val account: UnlockedAccount,
    private val selected: UnlockRequest,
) {
    private lateinit var request: PasskeyCreateRequest

    fun run() = unlock.background(::placed) {
        ProviderDiagnostics.capture(activity, ProviderStep.PASSKEY_PLACE) {
            // The final OS request is authoritative; the pending intent's target is not.
            val provider = checkNotNull(PendingIntentHandler.retrieveProviderCreateCredentialRequest(activity.intent))
            request = PasskeyCreateRequest.interactive(activity, provider, selected.target, selected.rpId)
            unlock.requireActive()
            require(selected.profile != null && account.personalVaultId() == selected.profile)
            account.passkeyPlace(request.creation)
        }
    }

    private fun placed(result: Result<PasskeyPlace>) {
        val place = result.getOrElse { return failed(ProviderStep.PASSKEY_PLACE, it) }
        if (place.exists) {
            val response = Intent()
            PendingIntentHandler.setCreateCredentialException(
                response, CreatePublicKeyCredentialDomException(InvalidStateError()),
            )
            return finish(response)
        }
        val item = place.itemId ?: return newLogin(place.vaults)
        val vault = place.vaults.singleOrNull { it.vaultId == place.vaultId }
            ?: return failed(ProviderStep.PASSKEY_PLACE, IllegalStateException())
        val label = "${place.title.orEmpty()} · ${vault.label(activity)}"
        unlock.show(
            AlertDialog.Builder(activity)
                .setMessage(activity.getString(R.string.passkey_add_to_login, request.creation.rpId, label))
                .setPositiveButton(R.string.passkey_save) { _, _ -> save(vault.vaultId, item) }
                .setNeutralButton(R.string.passkey_new_login) { _, _ -> newLogin(place.vaults) }
                .setNegativeButton(android.R.string.cancel) { _, _ -> cancel() }
                .setOnCancelListener { cancel() }
                .create(),
        )
    }

    private fun newLogin(vaults: List<SaveVault>) =
        unlock.chooseVault(activity, vaults, ::cancel) { save(it, null) }

    private fun save(vaultId: String, itemId: String?) = unlock.background({ result ->
        result.onSuccess(::finish).onFailure { failed(ProviderStep.PASSKEY_CREATE, it) }
    }) {
        ProviderDiagnostics.capture(activity, ProviderStep.PASSKEY_CREATE) {
            require(selected.profile != null && account.personalVaultId() == selected.profile)
            unlock.beginWrite()
            val made = account.passkeyCreate(request.creation, vaultId, itemId)
            // A failed index refresh must not turn a committed registration into a failure.
            account.refreshPasskeyIndex(activity)
            Intent().also { PendingIntentHandler.setCreateCredentialResponse(it, request.response(made)) }
        }
    }

    private fun failed(step: ProviderStep, error: Throwable) {
        val code = ProviderDiagnostics.record(activity, step, error)
        if (ProviderDiagnostics.cancelled(error)) return cancel()
        val response = Intent()
        PendingIntentHandler.setCreateCredentialException(response, CreateCredentialUnknownException(code))
        finish(response)
    }

    fun cancel() {
        val response = Intent()
        PendingIntentHandler.setCreateCredentialException(response, CreateCredentialCancellationException())
        finish(response)
    }

    private fun finish(response: Intent) {
        if (!unlock.active) return
        activity.setResult(Activity.RESULT_OK, response)
        activity.finish()
    }
}
