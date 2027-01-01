package dev.rs_pass.autofill.fill

import android.app.assist.AssistStructure
import android.os.Build
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import dev.rs_pass.ffi.Target

/** Credential fields in one native app or one web document of the OS-reported package. */
class FillTarget(
    val target: Target,
    val usernameIds: List<AutofillId>,
    val passwordIds: List<AutofillId>,
    val codeIds: List<AutofillId> = emptyList(),
    internal val usernameStep: AutofillId? = null,
    internal val passwordStep: AutofillId? = null,
    internal val packageName: String = (target as? Target.App)?.`package`.orEmpty(),
    internal val newPasswordIds: List<AutofillId> = emptyList(),
) {
    internal val savePasswordIds: List<AutofillId> get() = newPasswordIds.ifEmpty { passwordIds }
    val allIds: List<AutofillId> get() = usernameIds + passwordIds

    val url: String get() = when (target) {
        is Target.Web -> target.url
        is Target.App -> "androidapp://${target.`package`}"
    }

    internal fun permitted(trust: WebFormTrust): Boolean =
        target !is Target.Web || trust.permits(packageName, target.url)

    companion object {
        fun parse(structure: AssistStructure, focused: AutofillId?): FillTarget? =
            fields(structure, focused)?.target(structure.activityComponent.packageName)

        internal fun submitted(
            structure: AssistStructure, focused: AutofillId?, permits: (FillTarget) -> Boolean,
        ): Pair<FillTarget, Submitted>? {
            val fields = fields(structure, focused) ?: return null
            val fill = fields.target(structure.activityComponent.packageName) ?: return null
            if (!permits(fill)) return null
            val password = fields.passwords.submitted(fields::text) ?: return null
            val username = fill.usernameIds.firstNotNullOfOrNull(fields::text).orEmpty()
            return fill to Submitted(username, password)
        }

        /** Read the already-bound OS field only after both structures and their ownership match. */
        internal fun submittedStep(structure: AssistStructure, id: AutofillId): String? =
            fields(structure, id)?.text(id)

        private fun fields(structure: AssistStructure, focused: AutofillId?): Fields? {
            val form = FormWindows()
            for (i in 0 until structure.windowNodeCount) {
                form.walk(structure.getWindowNodeAt(i).rootViewNode)
            }
            return form.selected(focused)
        }
    }
}

class Submitted(val username: String, val password: String, val needsConfirmation: Boolean = false)

/** A native toolbar, another window, and child frames cannot contribute fields to the page. */
private class FormWindows {
    private val groups = mutableListOf<Fields>()
    private val ids = mutableSetOf<AutofillId>()
    private var duplicateId = false

    fun walk(root: AssistStructure.ViewNode) = walk(root, group(null), false)

    private fun group(origin: String?) = Fields(origin).also(groups::add)

    private fun walk(node: AssistStructure.ViewNode, parent: Fields?, inWeb: Boolean) {
        val html = node.htmlInfo
        if (html?.tag?.lowercase() in setOf("frame", "iframe")) return
        val domain = node.webDomain
        val web = inWeb || domain != null || html != null || node.className == "android.webkit.WebView"
        val fields = if (domain != null) {
            val scheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) node.webScheme else null
            val origin = WebFormTrust.origin(scheme, domain) ?: return
            if (parent?.origin != null && parent.origin != origin) return
            if (parent?.origin == origin) parent else group(origin)
        } else if (web && parent?.origin == null) null else parent
        val id = node.autofillId
        if (id != null && node.autofillType == View.AUTOFILL_TYPE_TEXT) {
            if (!ids.add(id)) duplicateId = true
            fields?.add(node, id)
        }
        for (i in 0 until node.childCount) walk(node.getChildAt(i), fields, web)
    }

    fun selected(id: AutofillId?): Fields? {
        if (duplicateId) return null
        return groups.singleOrNull { it.hasCredentials && (id == null || it.contains(id)) }
    }
}

private class Fields(val origin: String?) {
    private val usernames = mutableListOf<AutofillId>()
    val passwords = PasswordFields<AutofillId>()
    private val codes = mutableListOf<AutofillId>()
    private val stepUsers = mutableSetOf<AutofillId>()
    private val stepPasswords = mutableSetOf<AutofillId>()
    private val nodes = mutableMapOf<AutofillId, AssistStructure.ViewNode>()
    private var beforePassword: AutofillId? = null
    private var lastText: AutofillId? = null
    val hasCredentials: Boolean get() = usernames.isNotEmpty() || !passwords.empty || codes.isNotEmpty()

    fun contains(id: AutofillId): Boolean = nodes.containsKey(id)
    fun text(id: AutofillId): String? = nodes[id]?.autofillValue?.takeIf { it.isText }
        ?.textValue?.toString()?.takeIf { it.isNotEmpty() }

    fun target(app: String): FillTarget? {
        if (!hasCredentials) return null
        val users = usernames.ifEmpty { listOfNotNull(beforePassword) }
        val user = users.singleOrNull()?.takeIf { codes.isEmpty() && passwords.empty && it in stepUsers }
        val password = passwords.current.singleOrNull()?.takeIf {
            codes.isEmpty() && users.isEmpty() && passwords.replacement.isEmpty() && it in stepPasswords
        }
        return FillTarget(
            origin?.let { Target.Web(it) } ?: Target.App(app), users, passwords.current, codes, user, password, app,
            passwords.replacement,
        )
    }

    fun add(node: AssistStructure.ViewNode, id: AutofillId) {
        nodes[id] = node
        val hints = node.autofillHints.orEmpty().map { it.lowercase() }
        val html = node.htmlInfo
        val attrs = html?.attributes.orEmpty()
        val type = attrs.firstOrNull { it.first.equals("type", true) }?.second?.lowercase()
        val autocomplete = attrs.firstOrNull { it.first.equals("autocomplete", true) }?.second.orEmpty()
            .lowercase().trim().split(Regex("\\s+"))
        val native = origin == null && node.className == "android.widget.EditText"
        val input = origin != null && html?.tag.equals("input", true)
        when {
            hints.any { it.contains("otp") || it.contains("one-time-code") } || "one-time-code" in autocomplete -> codes += id
            hints.any { it.contains("password") } || "new-password" in autocomplete ||
                "current-password" in autocomplete || type == "password" || isPassword(node) -> {
                if (passwords.empty) beforePassword = lastText
                passwords.add(id, hints, autocomplete)
                if (native || input) stepPasswords += id
            }
            hints.any { it.contains("username") || it.contains("email") } || type == "email" ||
                "username" in autocomplete || "email" in autocomplete -> {
                usernames += id
                if ((native && "username" in hints) || (input && ("username" in autocomplete ||
                        "email" in autocomplete || type == "email" || "username" in hints))) stepUsers += id
            }
            else -> lastText = id
        }
    }

    private fun isPassword(node: AssistStructure.ViewNode): Boolean {
        val type = node.inputType
        val variation = type and InputType.TYPE_MASK_VARIATION
        return when (type and InputType.TYPE_MASK_CLASS) {
            InputType.TYPE_CLASS_TEXT -> variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            InputType.TYPE_CLASS_NUMBER -> variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD
            else -> false
        }
    }
}
