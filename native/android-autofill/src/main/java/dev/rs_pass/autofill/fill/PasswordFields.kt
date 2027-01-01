package dev.rs_pass.autofill.fill

/** New-password fields are save-only, regardless of where confirmation appears in the form. */
internal class PasswordFields<Id> {
    val current = mutableListOf<Id>()
    val replacement = mutableListOf<Id>()
    val empty: Boolean get() = current.isEmpty() && replacement.isEmpty()

    fun add(id: Id, hints: List<String>, autocomplete: List<String>) {
        val new = "new-password" in autocomplete || hints.any {
            it == "newpassword" || it == "new-password" || it == "confirmpassword" || it == "confirm-password"
        }
        if (new) replacement += id else current += id
    }

    fun submitted(text: (Id) -> String?): String? {
        val fields = replacement.ifEmpty { current }
        val value = fields.firstOrNull()?.let(text)?.takeIf { it.isNotEmpty() } ?: return null
        return value.takeIf { fields.all { id -> text(id) == value } }
    }
}
