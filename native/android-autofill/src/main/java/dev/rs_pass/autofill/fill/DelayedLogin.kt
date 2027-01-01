package dev.rs_pass.autofill.fill

import android.os.Build
import android.os.Bundle
import android.service.autofill.FillContext
import android.service.autofill.FillRequest
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import androidx.annotation.RequiresApi
import androidx.core.os.BundleCompat

/** IDs carried by Android between fill requests. Submitted values stay in its contexts. */
internal class DelayedLogin private constructor(
    private val usernameRequest: Int,
    val usernameId: AutofillId,
    private val password: PasswordStep? = null,
) {
    private class PasswordStep(val requestId: Int, val id: AutofillId)

    val paired: Boolean get() = password != null

    @RequiresApi(Build.VERSION_CODES.Q)
    fun delayedSaveInfo(): SaveInfo = SaveInfo.Builder(
        SaveInfo.SAVE_DATA_TYPE_USERNAME, arrayOf(usernameId),
    ).setFlags(SaveInfo.FLAG_DELAY_SAVE).build()

    fun state(): Bundle = Bundle().apply {
        putInt(USERNAME_REQUEST, usernameRequest)
        putParcelable(USERNAME_ID, usernameId)
        password?.let {
            putInt(PASSWORD_REQUEST, it.requestId)
            putParcelable(PASSWORD_ID, it.id)
        }
    }

    @RequiresApi(Build.VERSION_CODES.Q)
    private fun verifiedUsername(prior: FillContext?, fill: FillTarget): FillContext? {
        prior ?: return null
        if (prior.requestId != usernameRequest || prior.focusedId != usernameId) return null
        val first = FillTarget.parse(prior.structure, prior.focusedId) ?: return null
        return prior.takeIf { matches(first, fill, usernameId) }
    }

    companion object {
        private const val USERNAME_REQUEST = "login_username_request"
        private const val USERNAME_ID = "login_username_id"
        private const val PASSWORD_REQUEST = "login_password_request"
        private const val PASSWORD_ID = "login_password_id"

        @RequiresApi(Build.VERSION_CODES.Q)
        fun forFill(request: FillRequest, fill: FillTarget): DelayedLogin? {
            val current = request.fillContexts.lastOrNull() ?: return null
            val username = fill.usernameStep
            if (username != null && username == current.focusedId) return DelayedLogin(current.requestId, username)
            val password = fill.passwordStep ?: return null
            if (password != current.focusedId) return null

            val prior = fromState(request.clientState) ?: return null
            prior.verifiedUsername(request.fillContexts.getOrNull(request.fillContexts.lastIndex - 1), fill) ?: return null
            return DelayedLogin(prior.usernameRequest, prior.usernameId, PasswordStep(current.requestId, password))
        }

        fun fromState(state: Bundle?): DelayedLogin? {
            if (state == null || !state.containsKey(USERNAME_REQUEST)) return null
            val id = BundleCompat.getParcelable(state, USERNAME_ID, AutofillId::class.java) ?: return null
            val terminal = if (state.containsKey(PASSWORD_REQUEST)) {
                val passwordId = BundleCompat.getParcelable(state, PASSWORD_ID, AutofillId::class.java) ?: return null
                PasswordStep(state.getInt(PASSWORD_REQUEST), passwordId)
            } else null
            return DelayedLogin(state.getInt(USERNAME_REQUEST), id, terminal)
        }

        fun submitted(request: SaveRequest, permits: (FillTarget) -> Boolean): Pair<FillTarget, Submitted>? {
            val contexts = request.fillContexts
            val current = contexts.lastOrNull() ?: return null
            val plan = fromState(request.clientState)
            if (plan?.password == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                val focused = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) current.focusedId else null
                return FillTarget.submitted(current.structure, focused, permits)
            }
            val password = plan.password
            if (current.requestId != password.requestId || current.focusedId != password.id) return null

            val fill = FillTarget.parse(current.structure, current.focusedId) ?: return null
            if (!permits(fill)) return null
            // SaveRequest can merge older sessions between the pair bound during onFillRequest.
            // Resolve both original OS identifiers uniquely, then recheck the form and target.
            val source = contexts.dropLast(1).singleOrNull {
                it.requestId == plan.usernameRequest && it.focusedId == plan.usernameId
            }
            val prior = plan.verifiedUsername(source, fill) ?: return null
            val username = FillTarget.submittedStep(prior.structure, plan.usernameId) ?: return null
            val value = FillTarget.submittedStep(current.structure, password.id) ?: return null
            return fill to Submitted(username, value, needsConfirmation = true)
        }

        // The framework can return unrelated contexts from other activities in the same task.
        internal fun matches(first: FillTarget, last: FillTarget, usernameId: AutofillId): Boolean {
            return first.packageName.isNotEmpty() && first.packageName == last.packageName && first.target == last.target &&
                first.usernameStep == usernameId && last.passwordStep != null
        }
    }
}
