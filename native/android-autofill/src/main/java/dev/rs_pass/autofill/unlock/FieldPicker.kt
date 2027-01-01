package dev.rs_pass.autofill.unlock

import android.app.Activity
import android.app.AlertDialog
import android.app.KeyguardManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Parcelable
import android.os.PowerManager
import android.service.autofill.FillResponse
import android.view.autofill.AutofillManager
import android.widget.Toast
import androidx.core.content.ContextCompat
import dev.rs_pass.autofill.ProviderDiagnostics
import dev.rs_pass.autofill.ProviderStep
import dev.rs_pass.autofill.R
import dev.rs_pass.autofill.displayTitle
import dev.rs_pass.autofill.fill.FillDatasets
import dev.rs_pass.ffi.CredentialKind
import dev.rs_pass.ffi.CredentialSelection
import dev.rs_pass.ffi.ProviderCounterField
import dev.rs_pass.ffi.Suggestion
import dev.rs_pass.ffi.counterCodeDestination
import dev.rs_pass.ffi.UnlockedAccount

/** Unlocked native picker for one field group. Only an explicitly confirmed HOTP selection consumes. */
internal class FieldPicker(
    private val activity: UnlockActivity,
    private val unlock: AccountUnlock,
    private val account: UnlockedAccount,
    private val request: UnlockRequest,
) : AutoCloseable {
    private val loginPicker = request.mode == UnlockRequest.Mode.PickLogin || request.mode == UnlockRequest.Mode.Response
    private val step = if (loginPicker) ProviderStep.FILL else ProviderStep.ONE_TIME_CODES
    private val lifetime = CodeRequest()
    private var dialog: AlertDialog? = null
    @Volatile private var closed = false
    private var registered = false
    private val screenOff = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) = cancel()
    }

    fun run() {
        try {
            ContextCompat.registerReceiver(
                activity, screenOff, IntentFilter(Intent.ACTION_SCREEN_OFF),
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
            registered = true
        } catch (error: Exception) {
            return failed(error)
        }
        unlock.background({ result ->
            if (!active() || !lifetime.listed()) return@background cancel()
            result.onSuccess { pick(it, manual = false) }.onFailure(::failed)
        }) {
            ProviderDiagnostics.capture(activity, step) {
                if (loginPicker) {
                    activity.loginSuggestions(account)
                } else {
                    account.oneTimeCodeSuggestions(request.target) + account.counterCodeSuggestions(request.target)
                }
            }
        }
    }

    private fun pick(suggestions: List<Suggestion>, manual: Boolean) {
        if (suggestions.isEmpty() && loginPicker) return cancel()
        val title = when {
            loginPicker -> R.string.choose_login
            manual -> R.string.other_counter_codes
            else -> R.string.one_time_codes
        }
        val dialogBuilder = AlertDialog.Builder(activity).setTitle(title)
        if (suggestions.isEmpty()) {
            dialogBuilder.setMessage(if (manual) R.string.no_other_counter_codes else R.string.no_matching_codes)
        } else {
            val labels = suggestions.map { entry ->
                val name = name(entry, suggestions)
                if (entry.kind == CredentialKind.COUNTER_CODE) "$name\n${activity.getString(R.string.hotp_generate_next)}" else name
            }
            dialogBuilder.setItems(labels.toTypedArray()) { _, index ->
                if (!active() || !lifetime.confirm()) return@setItems
                val suggestion = suggestions[index]
                if (suggestion.kind == CredentialKind.COUNTER_CODE) {
                    confirm(suggestion, name(suggestion, suggestions))
                } else {
                    fill(suggestion)
                }
            }
        }
        if (!loginPicker && !manual) {
            dialogBuilder.setNeutralButton(R.string.other_counter_codes) { _, _ -> otherCodes() }
        }
        dialog = dialogBuilder.setNegativeButton(R.string.not_now) { _, _ -> cancel() }
            .setOnCancelListener { cancel() }.show()
    }

    private fun otherCodes() = unlock.background({ result ->
        if (closed || !active()) cancel()
        else result.onSuccess { pick(it, manual = true) }.onFailure(::failed)
    }) {
        ProviderDiagnostics.capture(activity, step) { account.otherCounterCodes(request.target) }
    }

    private fun name(suggestion: Suggestion, suggestions: List<Suggestion>): String {
        val title = suggestion.displayTitle(suggestions)
        val item = if (suggestion.username.isEmpty()) title else "$title — ${suggestion.username}"
        val label = when (val field = suggestion.counterField) {
            is ProviderCounterField.CustomId -> field.label.ifEmpty { activity.getString(R.string.unnamed_counter_field) }
            is ProviderCounterField.CustomLabel -> field.label
            else -> return item
        }
        return "$item · $label"
    }

    private fun confirm(suggestion: Suggestion, name: String) {
        val destination = counterCodeDestination(request.target) ?: return cancel()
        val detail = activity.getString(R.string.hotp_destination, name, destination)
        dialog = AlertDialog.Builder(activity)
            .setTitle(R.string.hotp_confirm_title)
            .setMessage("$detail\n\n${activity.getString(R.string.hotp_confirm_message)}")
            .setPositiveButton(R.string.hotp_generate_fill) { _, _ -> fill(suggestion) }
            .setNegativeButton(R.string.not_now) { _, _ -> cancel() }
            .setOnCancelListener { cancel() }
            .show()
    }

    private fun fill(suggestion: Suggestion) {
        unlock.background({ result ->
            if (!active()) return@background cancel()
            result.onSuccess { response ->
                if (!lifetime.finish()) return@onSuccess
                activity.setResult(Activity.RESULT_OK, Intent().putExtra(
                    AutofillManager.EXTRA_AUTHENTICATION_RESULT, response,
                ))
                close()
                activity.finish()
            }.onFailure(::failed)
        }) {
            check(active() && lifetime.consume())
            ProviderDiagnostics.capture(activity, step) { selected(suggestion) }
        }
    }

    private fun selected(suggestion: Suggestion): Parcelable {
        val selection = CredentialSelection(suggestion.vaultId, suggestion.itemId, suggestion.username, false)
        if (loginPicker) {
            val dataset = if (request.passwordIds.isEmpty()) {
                FillDatasets.username(activity, request, account.username(selection, request.target))
            } else {
                FillDatasets.filled(activity, request, account.login(selection, request.target))
            }
            return if (request.mode == UnlockRequest.Mode.Response) FillDatasets.selected(request, dataset) else dataset
        }
        val code = if (suggestion.kind == CredentialKind.COUNTER_CODE) {
            account.consumeCounterCode(suggestion, request.target).code
        } else {
            account.oneTimeCode(selection, request.target).code
        }
        val dataset = FillDatasets.code(activity, request.codeIds, suggestion, code)
        return if (request.mode == UnlockRequest.Mode.Codes) {
            FillResponse.Builder().addDataset(dataset).build()
        } else dataset
    }

    private fun active(): Boolean = unlock.active && !closed &&
        activity.getSystemService(PowerManager::class.java).isInteractive &&
        !activity.getSystemService(KeyguardManager::class.java).isDeviceLocked

    private fun failed(error: Throwable) {
        val code = ProviderDiagnostics.record(activity, step, error)
        if (!ProviderDiagnostics.cancelled(error)) {
            val text = activity.getString(R.string.fill_failed)
            Toast.makeText(activity, if (code == null) text else "$text\n$code", Toast.LENGTH_LONG).show()
        }
        cancel()
    }

    private fun cancel() {
        lifetime.cancel()
        close()
        activity.finish()
    }

    override fun close() {
        lifetime.cancel()
        if (closed) return
        closed = true
        dialog?.dismiss()
        if (registered) activity.unregisterReceiver(screenOff)
    }
}
