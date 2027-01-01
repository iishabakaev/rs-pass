package dev.rs_pass.autofill.fill

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import dev.rs_pass.autofill.R
import dev.rs_pass.autofill.credentials.AssetLinks
import dev.rs_pass.ffi.webCredentialDomain
import org.json.JSONObject
import java.net.URI
import java.security.MessageDigest

/** Website-scoped classic Autofill requires an authenticated browser or an RP-authorized WebView. */
internal class WebFormTrust(
    private val signers: (String) -> Set<String>,
    private val pinned: (String) -> Set<String>,
    private val links: AssetLinks = AssetLinks(),
    private val registrable: (String) -> String? = ::webCredentialDomain,
) {
    constructor(context: Context) : this(
        { app -> currentSigners(context.packageManager, app) },
        { app -> browserSigners(context, app) },
    )

    fun permits(app: String, origin: String): Boolean {
        val observed = signers(app)
        if (observed.isEmpty()) return false
        if (pinned(app).containsAll(observed)) return true
        val uri = URI(origin)
        if (uri.scheme != "https" || uri.port != -1) return false
        val domain = registrable(origin) ?: return false
        return links.permits(domain, app, observed) &&
            (domain == uri.host || links.permits(uri.host, app, observed))
    }

    companion object {
        /** Only an explicit HTTP(S) authority can scope a web field. */
        fun origin(scheme: String?, authority: String): String? {
            val protocol = scheme?.lowercase() ?: return null
            if (protocol !in setOf("https", "http")) return null
            val uri = runCatching { URI("$protocol://$authority") }.getOrNull() ?: return null
            val host = uri.host?.lowercase() ?: return null
            if (uri.rawUserInfo != null || uri.rawPath.isNotEmpty() || uri.rawQuery != null || uri.rawFragment != null) return null
            val port = uri.port
            if (port != -1 && port !in 1..65535) return null
            val expected = if (port == -1) host else "$host:$port"
            if (!authority.equals(expected, true)) return null
            val default = if (protocol == "https") 443 else 80
            return if (port == -1 || port == default) "$protocol://$host" else "$protocol://$host:$port"
        }

        @Suppress("DEPRECATION")
        private fun currentSigners(pm: PackageManager, app: String): Set<String> {
            val signatures = try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    pm.getPackageInfo(app, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo?.apkContentsSigners
                } else {
                    pm.getPackageInfo(app, PackageManager.GET_SIGNATURES).signatures
                }
            } catch (_: PackageManager.NameNotFoundException) {
                null
            }
            return signatures.orEmpty().mapTo(mutableSetOf()) { signature ->
                MessageDigest.getInstance("SHA-256").digest(signature.toByteArray()).joinToString(":") {
                    "%02X".format(it.toInt() and 255)
                }
            }
        }

        private fun browserSigners(context: Context, app: String): Set<String> {
            val policy = context.resources.openRawResource(R.raw.privileged_browsers)
                .bufferedReader().use { JSONObject(it.readText()).getJSONArray("apps") }
            for (i in 0 until policy.length()) {
                val info = policy.getJSONObject(i).getJSONObject("info")
                if (info.getString("package_name") != app) continue
                val certificates = info.getJSONArray("signatures")
                return (0 until certificates.length()).mapNotNullTo(mutableSetOf()) {
                    val entry = certificates.getJSONObject(it)
                    entry.getString("cert_fingerprint_sha256").takeIf { entry.getString("build") == "release" }
                }
            }
            return emptySet()
        }
    }
}
