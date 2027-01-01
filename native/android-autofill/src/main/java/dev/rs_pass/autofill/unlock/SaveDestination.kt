package dev.rs_pass.autofill.unlock

import android.app.AlertDialog
import android.content.Context
import dev.rs_pass.autofill.R
import dev.rs_pass.ffi.SaveVault

internal fun SaveVault.label(context: Context): String = when {
    name.isNotEmpty() -> name
    personal -> context.getString(R.string.personal_vault)
    else -> context.getString(R.string.unnamed_vault)
}

/** A sole shared vault still needs explicit consent. */
internal fun AccountUnlock.chooseVault(
    activity: UnlockActivity, vaults: List<SaveVault>, cancel: () -> Unit, save: (String) -> Unit,
) {
    if (!active) return
    if (vaults.isEmpty()) return cancel()
    val only = vaults.singleOrNull()
    if (only?.personal == true) return save(only.vaultId)
    val names = vaults.map { it.label(activity) }
    val choices = names.mapIndexed { i, label ->
        if (names.count { it == label } == 1) label else "$label · ${vaults[i].vaultId}"
    }
    show(
        AlertDialog.Builder(activity)
            .setTitle(R.string.save_to_vault)
            .setItems(choices.toTypedArray()) { _, i -> if (active) save(vaults[i].vaultId) }
            .setOnCancelListener { if (active) cancel() }
            .create(),
    )
}
