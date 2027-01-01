package dev.rs_pass.autofill.credentials

import android.content.Context
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.credentials.provider.CallingAppInfo
import dev.rs_pass.ffi.Target
import org.json.JSONObject
import java.net.URI
import java.security.MessageDigest

/** Authenticated caller, RP and client data for a single create or get request. */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
internal class PasskeyCaller private constructor(
    val target: Target,
    val rpId: String,
    val hash: ByteArray,
    val encodedClientData: String,
) {
    companion object {
        fun resolve(
            context: Context, app: CallingAppInfo, request: JSONObject, create: Boolean, hash: ByteArray?,
            links: AssetLinks = AssetLinks(),
        ): PasskeyCaller? {
            if (app.isOriginPopulated()) {
                val origin = BrowserOrigin.trusted(context, app) ?: return null
                return browser(origin, request, create, hash)
            }
            if (hash != null) return null
            val rpId = rpId(request, create, "")
            val certificates = app.signingInfo.apkContentsSigners.orEmpty()
            if (certificates.isEmpty()) return null
            val digests = certificates.map { sha256(it.toByteArray()) }
            val fingerprints = digests.mapTo(mutableSetOf()) { digest ->
                digest.joinToString(":") { "%02X".format(it.toInt() and 255) }
            }
            val challenge = request.getString("challenge")
            PasskeyRequest.binary(challenge)
            if (!links.permits(rpId, app.packageName, fingerprints)) return null
            val clientData = JSONObject()
                .put("type", if (create) "webauthn.create" else "webauthn.get")
                .put("challenge", challenge)
                .put("origin", "android:apk-key-hash:${PasskeyRequest.encode(digests.first())}")
                .put("crossOrigin", false)
                .put("androidPackageName", app.packageName)
                .toString().toByteArray(Charsets.UTF_8)
            return PasskeyCaller(Target.App(app.packageName), rpId, sha256(clientData), PasskeyRequest.encode(clientData))
        }

        /** A privileged browser supplies the exact hash and owns the client data in the web response. */
        fun browser(origin: String, request: JSONObject, create: Boolean, hash: ByteArray?): PasskeyCaller? {
            if (hash == null || hash.size != 32) return null
            val page = runCatching { URI(origin) }.getOrNull() ?: return null
            if (page.host == null || !(page.scheme == "https" ||
                    (page.scheme == "http" && page.host in listOf("localhost", "127.0.0.1")))) return null
            val rpId = rpId(request, create, page.host)
            if (rpId.isBlank()) return null
            return PasskeyCaller(Target.Web(origin), rpId, hash, "")
        }

        private fun rpId(request: JSONObject, create: Boolean, default: String): String =
            if (create) request.getJSONObject("rp").optString("id", default) else request.optString("rpId", default)

        private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    }
}
