package dev.rs_pass.autofill

import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.credentials.CredentialManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.view.autofill.AutofillManager
import dev.rs_pass.autofill.credentials.CredentialService

/** rs-pass as the OS autofill service or (Android 14+) credential provider. */
class AutofillSettings(private val context: Context) {
    private val autofill = context.getSystemService(AutofillManager::class.java)

    val supported: Boolean get() = autofill?.isAutofillSupported == true

    val enabled: Boolean
        get() = autofill?.hasEnabledAutofillServices() == true || credentialProviderEnabled()

    private fun credentialProviderEnabled(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return false
        val manager = context.getSystemService(CredentialManager::class.java) ?: return false
        return manager.isEnabledCredentialProviderService(
            ComponentName(context, CredentialService::class.java),
        )
    }

    /** The OS screen that picks the autofill service; general settings where it is missing. */
    fun open() {
        val pick = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE)
            .setData(Uri.parse("package:${context.packageName}"))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        try {
            context.startActivity(pick)
        } catch (_: ActivityNotFoundException) {
            context.startActivity(
                Intent(Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            )
        }
    }
}
