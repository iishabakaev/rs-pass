package dev.rs_pass.autofill

import android.content.Context
import dev.rs_pass.ffi.personalVaultId
import java.io.File

/** Where the app keeps the account: Tauri `app_data_dir()` = `Context.dataDir` on Android. */
class AccountFiles(context: Context) {
    val dataDir: String = context.dataDir.path
    val keyDir: String = File(context.dataDir, "keys").path

    /** Id of `vault.rspass`: the id the app stores its biometric KEK under. */
    fun personalVaultId(): String? = personalVaultId(dataDir)
}
