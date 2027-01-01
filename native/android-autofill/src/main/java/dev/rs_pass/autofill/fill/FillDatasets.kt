package dev.rs_pass.autofill.fill

import android.content.Context
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.service.autofill.FillResponse
import android.service.autofill.SaveInfo
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import dev.rs_pass.autofill.R
import dev.rs_pass.autofill.unlock.UnlockRequest
import dev.rs_pass.ffi.Login
import dev.rs_pass.ffi.Suggestion

/**
 * Autofill datasets. Locked suggestions carry no values: each needs authentication by the
 * unlock activity, which answers with the filled dataset.
 */
@Suppress("DEPRECATION") // Dataset.Builder(RemoteViews) / setValue: Presentations need API 33.
internal object FillDatasets {
    const val SAVE_PROFILE = "dev.rs_pass.autofill.SAVE_PROFILE"

    /** Always offer the same authenticated picker, independently of any hidden matches. */
    fun locked(
        context: Context, fill: FillTarget, suggestions: List<Suggestion>, delayed: DelayedLogin?, profile: String? = null,
    ): FillResponse? {
        val info = saveInfo(fill, delayed)
        val response = saving(info, delayed, profile)
        if (profile == null || (fill.allIds.isEmpty() && fill.codeIds.isEmpty())) {
            return if (info == null) null else response.build()
        }
        if (fill.codeIds.isNotEmpty()) {
            val request = UnlockRequest(
                UnlockRequest.Mode.PickCode, fill.target, codeIds = ArrayList(fill.codeIds), profile = profile,
            )
            response.addDataset(lockedDataset(context, context.getString(R.string.unlock_to_code), fill.codeIds, request, 0))
        }
        if (fill.allIds.isEmpty()) return response.build()
        suggestions.forEachIndexed { i, s ->
            val request = UnlockRequest(
                UnlockRequest.Mode.Dataset, fill.target, s.vaultId, s.itemId,
                ArrayList(fill.usernameIds), ArrayList(fill.passwordIds), profile = profile, username = s.username,
            )
            response.addDataset(lockedDataset(context, label(s), fill.allIds, request, i))
        }
        val pick = UnlockRequest(
            UnlockRequest.Mode.PickLogin, fill.target,
            usernameIds = ArrayList(fill.usernameIds), passwordIds = ArrayList(fill.passwordIds),
            saveState = delayed?.state(), profile = profile,
        )
        val login = lockedDataset(context, context.getString(R.string.unlock_to_fill), fill.allIds, pick, 0)
        return response.addDataset(login).build()
    }

    private fun lockedDataset(
        context: Context, label: String, ids: List<AutofillId>, request: UnlockRequest, index: Int,
    ): Dataset {
        val view = presentation(context, label)
        return Dataset.Builder(view).apply {
            ids.forEach { setValue(it, null, view) }
            setAuthentication(request.pendingIntent(context, index).intentSender)
        }.build()
    }

    /** A confirmed code can fill only the original code fields. */
    fun code(context: Context, ids: List<AutofillId>, suggestion: Suggestion, value: String): Dataset =
        Dataset.Builder(presentation(context, label(suggestion))).apply {
            ids.forEach { setValue(it, AutofillValue.forText(value)) }
        }.build()

    private fun saving(info: SaveInfo?, delayed: DelayedLogin?, profile: String?) =
        FillResponse.Builder().apply {
            if (info != null) {
                setSaveInfo(info)
                val state = delayed?.state() ?: Bundle()
                if (profile != null) state.putString(SAVE_PROFILE, profile)
                setClientState(state)
            }
        }

    /** Offer to save once a password was typed (`FillService.onSaveRequest`). */
    private fun saveInfo(fill: FillTarget, delayed: DelayedLogin?): SaveInfo? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && delayed?.paired == false) {
            return delayed.delayedSaveInfo()
        }
        if (fill.savePasswordIds.isEmpty()) return null
        val usernameIds = if (delayed != null) listOf(delayed.usernameId) else fill.usernameIds
        val type = SaveInfo.SAVE_DATA_TYPE_PASSWORD or
            if (usernameIds.isEmpty()) 0 else SaveInfo.SAVE_DATA_TYPE_USERNAME
        return SaveInfo.Builder(type, fill.savePasswordIds.toTypedArray())
            .apply { if (usernameIds.isNotEmpty()) setOptionalIds(usernameIds.toTypedArray()) }
            .setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
            .build()
    }

    /** Values for the picked login; only the unlock activity builds this. */
    fun filled(context: Context, request: UnlockRequest, login: Login): Dataset =
        filled(context, request.usernameIds, request.passwordIds, login.username, login)

    fun username(context: Context, request: UnlockRequest, username: String): Dataset =
        Dataset.Builder(presentation(context, username)).apply {
            request.usernameIds.forEach { setValue(it, AutofillValue.forText(username)) }
        }.build()

    /** Older response-level requests still receive SaveInfo and the one selected dataset. */
    fun selected(request: UnlockRequest, dataset: Dataset): FillResponse {
        val fill = FillTarget(request.target, request.usernameIds, request.passwordIds)
        val delayed = DelayedLogin.fromState(request.saveState)
        return saving(saveInfo(fill, delayed), delayed, request.profile).addDataset(dataset).build()
    }

    private fun filled(
        context: Context,
        usernameIds: List<AutofillId>,
        passwordIds: List<AutofillId>,
        label: String,
        login: Login,
    ): Dataset {
        val dataset = Dataset.Builder(presentation(context, label))
        usernameIds.forEach { dataset.setValue(it, AutofillValue.forText(login.username)) }
        passwordIds.forEach { dataset.setValue(it, AutofillValue.forText(login.password)) }
        return dataset.build()
    }

    private fun label(s: Suggestion) = if (s.username.isEmpty()) s.title else "${s.title} — ${s.username}"

    private fun presentation(context: Context, text: String) =
        RemoteViews(context.packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, text)
        }
}
