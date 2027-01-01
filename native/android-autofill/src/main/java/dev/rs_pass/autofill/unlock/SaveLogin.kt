package dev.rs_pass.autofill.unlock

import android.app.AlertDialog
import android.content.pm.PackageManager
import android.view.WindowManager
import android.widget.Toast
import dev.rs_pass.autofill.ProviderDiagnostics
import dev.rs_pass.autofill.ProviderStep
import dev.rs_pass.autofill.R
import dev.rs_pass.autofill.keys.SuggestKey
import dev.rs_pass.ffi.LoginCheck
import dev.rs_pass.ffi.LoginUpdate
import dev.rs_pass.ffi.SaveAction
import dev.rs_pass.ffi.UnlockedAccount

/**
 * Save step of [UnlockActivity]: the shared save-login rules (`login_check`) pick update, new
 * login or nothing. The activity owns the account through cancellation and delivery.
 */
class SaveLogin(
    private val activity: UnlockActivity,
    private val unlock: AccountUnlock,
    private val account: UnlockedAccount,
    private val login: PendingSave.Login,
    private val done: () -> Unit,
) {
    private var confirmation: AlertDialog? = null

    fun run() {
        if (!login.needsConfirmation) return checkLogin()
        val title = if (login.url.startsWith(APP_SCHEME)) {
            activity.getString(R.string.confirm_login_app, login.url.removePrefix(APP_SCHEME))
        } else {
            activity.getString(R.string.confirm_login_web, login.url, login.packageName)
        }
        val dialog = AlertDialog.Builder(activity)
            .setTitle(title)
            .setMessage(login.username)
            .setPositiveButton(R.string.confirm_login_save) { source, _ ->
                if (confirmation !== source) return@setPositiveButton
                confirmation = null
                checkLogin()
            }
            .setNegativeButton(android.R.string.cancel) { _, _ -> cancelUnconfirmed() }
            .setOnDismissListener { cancelUnconfirmed() }
            .create()
        confirmation = dialog
        dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        unlock.show(dialog)
    }

    private fun cancelUnconfirmed() {
        val dialog = confirmation ?: return
        confirmation = null
        dialog.dismiss()
        finish(null)
    }

    private fun checkLogin() = unlock.background(::checked) {
        require(login.belongsTo(account.personalVaultId()))
        account.loginCheck(login.url, login.username, login.password)
    }

    private fun checked(result: Result<LoginCheck>) {
        val check = result.getOrElse {
            val code = ProviderDiagnostics.record(activity, ProviderStep.SAVE_CHECK, it)
            return if (ProviderDiagnostics.cancelled(it)) finish(null) else finish(R.string.save_failed, code)
        }
        when (check.action) {
            SaveAction.NONE -> finish(null)
            SaveAction.UPDATE -> {
                val vault = check.vaultId ?: return finish(R.string.save_failed)
                val item = check.itemId ?: return finish(R.string.save_failed)
                val revision = check.revision?.takeIf { it.isNotEmpty() } ?: return finish(R.string.save_failed)
                save(vault, LoginUpdate(item, revision), R.string.login_updated)
            }
            SaveAction.SAVE -> unlock.chooseVault(activity, check.vaults, { finish(null) }) {
                save(it, null, R.string.login_saved)
            }
        }
    }

    private fun save(vaultId: String, update: LoginUpdate?, message: Int) {
        unlock.background({ result ->
            val error = result.exceptionOrNull()
            val code = error?.let { ProviderDiagnostics.record(activity, ProviderStep.SAVE_LOGIN, it) }
            when {
                error == null -> finish(message.takeIf { result.getOrThrow().changed })
                ProviderDiagnostics.cancelled(error) -> finish(null)
                else -> finish(R.string.save_failed, code)
            }
        }) {
            val title = if (update == null) appLabel() else null
            require(login.belongsTo(account.personalVaultId()))
            commitLogin(
                write = {
                    unlock.beginWrite()
                    account.loginSave(login.url, login.username, login.password, title, vaultId, update)
                },
                refresh = ::reseal,
                report = { ProviderDiagnostics.record(activity, ProviderStep.REFRESH_INDEX, it) },
            )
        }
    }

    /** Title of a new app login: the app's label when visible to us, else the package. */
    private fun appLabel(): String? {
        val pkg = login.url.removePrefix(APP_SCHEME).takeIf { it != login.url } ?: return null
        return try {
            val pm = activity.packageManager
            pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
        } catch (e: PackageManager.NameNotFoundException) {
            null
        }
    }

    /** New or changed login: refresh the locked index ("Suggest while locked" on). */
    private fun reseal() {
        val key = SuggestKey(activity).load() ?: return
        try {
            account.sealLockedIndex(key)
        } finally {
            key.fill(0)
        }
    }

    private fun finish(message: Int?, code: String? = null) {
        if (!unlock.active) return
        message?.let {
            val text = activity.getString(it)
            Toast.makeText(activity, if (code == null) text else "$text\n$code", Toast.LENGTH_SHORT).show()
        }
        done()
    }

    private companion object {
        const val APP_SCHEME = "androidapp://"
    }
}
