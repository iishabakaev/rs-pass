package dev.rs_pass.autofill.credentials

import android.content.Context
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.credentials.provider.CallingAppInfo
import dev.rs_pass.autofill.R

/** Only pinned browser packages and signing certificates may speak for a web origin. */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
internal object BrowserOrigin {
    fun trusted(context: Context, app: CallingAppInfo): String? {
        val allowlist = context.resources.openRawResource(R.raw.privileged_browsers)
            .bufferedReader().use { it.readText() }
        return trusted(app, allowlist)
    }

    fun trusted(app: CallingAppInfo, allowlist: String): String? = try {
        app.getOrigin(allowlist)
    } catch (_: IllegalStateException) {
        null
    } catch (_: SecurityException) {
        null
    }
}
