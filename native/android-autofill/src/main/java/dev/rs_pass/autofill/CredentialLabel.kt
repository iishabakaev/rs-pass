package dev.rs_pass.autofill

import dev.rs_pass.ffi.Suggestion

/** The locked tier has no vault name. Never add vault, site or ID there. */
internal fun Suggestion.displayTitle(rows: List<Suggestion>): String {
    val name = vaultName ?: return title
    val parts = mutableListOf(title, name, site.orEmpty())
    val peers = rows.filter {
        it.kind == kind && it.title == title && it.username == username &&
            it.vaultName == name && it.site == site && (it.vaultId != vaultId || it.itemId != itemId)
    }
    if (peers.isNotEmpty()) {
        var length = 6
        while (peers.any {
                it.vaultId.take(length) == vaultId.take(length) && it.itemId.take(length) == itemId.take(length)
            }) length++
        parts += "${vaultId.take(length)}/${itemId.take(length)}"
    } else if (name.isEmpty()) {
        parts += vaultId.take(6)
    }
    return parts.filter { it.isNotEmpty() }.joinToString(" · ")
}
