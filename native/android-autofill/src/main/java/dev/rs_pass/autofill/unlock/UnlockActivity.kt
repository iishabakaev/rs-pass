package dev.rs_pass.autofill.unlock

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import android.view.autofill.AutofillManager
import androidx.fragment.app.FragmentActivity
import dev.rs_pass.autofill.ProviderDiagnostics
import dev.rs_pass.autofill.ProviderStep
import dev.rs_pass.autofill.R
import dev.rs_pass.autofill.credentials.CredentialReply
import dev.rs_pass.autofill.credentials.CreatePasskey
import dev.rs_pass.autofill.credentials.PROVIDER_EVENTS_DEV
import dev.rs_pass.autofill.credentials.ProviderEventsDev
import dev.rs_pass.autofill.fill.FillDatasets
import dev.rs_pass.autofill.keys.KeyInvalidatedException
import dev.rs_pass.autofill.keys.SuggestKey
import dev.rs_pass.ffi.CredentialKind
import dev.rs_pass.ffi.Suggestion
import dev.rs_pass.ffi.UnlockedAccount

/**
 * Native unlock for the autofill providers (no web view): biometrics or master password,
 * then the answer the provider asked for. Secrets go to the result intent only.
 */
class UnlockActivity : FragmentActivity() {
    private lateinit var request: UnlockRequest
    private lateinit var unlock: AccountUnlock
    private lateinit var view: UnlockView
    private var picker: FieldPicker? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
        request = UnlockRequest.from(intent) ?: return finish()
        unlock = AccountUnlock(this, request.profile)
        if (request.mode == UnlockRequest.Mode.Save && !PendingSave.waiting(request.saveId)) return finish()
        view = UnlockView(
            this,
            when (request.mode) {
                UnlockRequest.Mode.Save -> R.string.unlock_title_save
                UnlockRequest.Mode.CreatePasskey -> R.string.unlock_title_passkey
                else -> R.string.unlock_title
            },
        )
        setContentView(view)
        view.unlock.setOnClickListener { submitPassword() }
        view.password.setOnEditorActionListener { _, _, _ -> submitPassword().let { true } }
        unlock.biometricVault { id ->
            if (id == null || !unlock.active || !view.unlock.isEnabled) return@biometricVault
            view.biometrics.visibility = View.VISIBLE
            view.biometrics.setOnClickListener { biometric(id) }
            if (savedInstanceState == null) biometric(id)
        }
    }

    override fun finish() {
        stopRequest()
        super.finish()
    }

    override fun onDestroy() {
        stopRequest()
        super.onDestroy()
    }

    override fun onStop() {
        stopRequest()
        if (!isFinishing) finish()
        super.onStop()
    }

    private fun stopRequest() {
        if (::unlock.isInitialized) unlock.stop()
        picker?.close()
        picker = null
        if (::request.isInitialized && request.mode == UnlockRequest.Mode.Save) PendingSave.clear(request.saveId)
    }

    private fun biometric(vaultId: String) {
        if (!unlock.active || !view.unlock.isEnabled) return
        view.busy(true)
        unlock.withBiometrics(vaultId) { result ->
            result.onSuccess(::reply).onFailure { e ->
                if (!unlock.active) return@onFailure
                view.busy(false)
                if (e is MasterPasswordRequired) {
                    view.biometrics.visibility = View.GONE
                    view.showError(R.string.master_required)
                    return@onFailure
                }
                val code = ProviderDiagnostics.record(this, ProviderStep.BIOMETRIC_UNLOCK, e)
                if (ProviderDiagnostics.cancelled(e)) return@onFailure
                if (e is KeyInvalidatedException) view.biometrics.visibility = View.GONE
                view.showError(R.string.biometric_failed, code)
            }
        }
    }

    private fun submitPassword() {
        if (!unlock.active || !view.unlock.isEnabled) return
        val text = view.password.text
        if (text.isEmpty()) return
        val password = text.toString()
        text.clear()
        view.busy(true)
        view.showError(null)
        unlock.withPassword(password) { result ->
            result.onSuccess(::reply).onFailure { error ->
                if (!unlock.active) return@onFailure
                val code = ProviderDiagnostics.record(this, ProviderStep.PASSWORD_UNLOCK, error)
                view.busy(false)
                if (!ProviderDiagnostics.cancelled(error)) view.showError(R.string.unlock_failed, code)
            }
        }
    }

    private fun reply(account: UnlockedAccount) {
        if (request.mode in pickerModes) {
            return FieldPicker(this, unlock, account, request).also { picker = it }.run()
        }
        if (request.mode == UnlockRequest.Mode.CreatePasskey) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                return CreatePasskey(this, unlock, account, request).run()
            }
            return finish()
        }
        if (request.mode == UnlockRequest.Mode.Save) {
            val login = PendingSave.take(request.saveId)?.takeIf { it.belongsTo(request.profile) } ?: return finish()
            return SaveLogin(this, unlock, account, login, ::finish).run()
        }
        val passwordCredential = PROVIDER_EVENTS_DEV &&
            request.mode == UnlockRequest.Mode.Credential && request.credentialId.isEmpty()
        unlock.background({ result ->
            result.onSuccess { answer ->
                setResult(RESULT_OK, answer)
                if (passwordCredential && ProviderEventsDev.retain(this, intent, request, account)) {
                    unlock.transfer()
                }
                finish()
            }.onFailure { error ->
                unlock.release()
                val step = if (request.mode == UnlockRequest.Mode.Credential || request.mode == UnlockRequest.Mode.DiscoverCredentials) {
                    ProviderStep.CREDENTIALS
                } else {
                    ProviderStep.FILL
                }
                val code = ProviderDiagnostics.record(this, step, error)
                view.busy(false)
                if (!ProviderDiagnostics.cancelled(error)) view.showError(R.string.fill_failed, code)
            }
        }) { answer(account) }
    }

    private fun answer(account: UnlockedAccount): Intent = when (request.mode) {
        UnlockRequest.Mode.Dataset -> {
            val selection = request.selection(this, account)
            unlock.requireActive()
            val login = account.login(selection, request.target)
            Intent().putExtra(
                AutofillManager.EXTRA_AUTHENTICATION_RESULT,
                FillDatasets.filled(this, request, login),
            )
        }
        UnlockRequest.Mode.Response, UnlockRequest.Mode.Codes, UnlockRequest.Mode.PickLogin,
        UnlockRequest.Mode.PickCode -> error("handled by FieldPicker")
        UnlockRequest.Mode.Save -> error("handled by SaveLogin")
        UnlockRequest.Mode.CreatePasskey -> error("handled by CreatePasskey")
        UnlockRequest.Mode.DiscoverCredentials -> {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) error("Credential Manager unavailable")
            CredentialReply.discover(this, intent, request, account)
        }
        UnlockRequest.Mode.Credential -> {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) error("Credential Manager unavailable")
            CredentialReply.answer(this, intent, request, account, unlock::requireActive)
        }
    }

    internal fun loginSuggestions(account: UnlockedAccount): List<Suggestion> {
        runCatching { refreshIndex(account) }
            .onFailure { ProviderDiagnostics.record(this, ProviderStep.REFRESH_INDEX, it) }
        return ProviderDiagnostics.capture(this, ProviderStep.SUGGESTIONS) {
            if (request.passwordIds.isEmpty()) account.usernameSuggestions(request.target)
            else account.suggestions(request.target).filter { it.kind == CredentialKind.PASSWORD }
        }
    }

    private fun refreshIndex(account: UnlockedAccount) {
        SuggestKey(this).load()?.let { key ->
            try {
                account.sealLockedIndex(key)
            } finally {
                key.fill(0)
            }
        }
    }

    private val pickerModes = setOf(
        UnlockRequest.Mode.Codes, UnlockRequest.Mode.PickCode, UnlockRequest.Mode.PickLogin, UnlockRequest.Mode.Response,
    )
}
