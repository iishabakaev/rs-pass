package dev.rs_pass.autofill.credentials

import android.os.SystemClock
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.URI
import javax.net.ssl.HttpsURLConnection

/** Credential sharing needs a statement from the RP for the OS-reported package and signer. */
internal class AssetLinks(
    private val load: (URI, Long) -> JSONArray? = ::fetchStatements,
) {
    // One instance serves a single OS request. Repeated options share its lookup budget.
    private data class Grant(val rp: String, val app: String, val signers: Set<String>)
    private val deadline by lazy { SystemClock.elapsedRealtime() + 5_000 }
    private val results = mutableMapOf<Grant, Boolean>()

    fun permits(rpId: String, app: String, fingerprints: Set<String>): Boolean {
        if (fingerprints.isEmpty() || !validHost(rpId)) return false
        return results.getOrPut(Grant(rpId, app, fingerprints)) { verify(rpId, app, fingerprints) }
    }

    private fun verify(rpId: String, app: String, fingerprints: Set<String>): Boolean {
        val pending = ArrayDeque<URI>()
        val seen = mutableSetOf<URI>()
        val approved = mutableSetOf<String>()
        pending.add(URI("https://$rpId/.well-known/assetlinks.json"))
        while (pending.isNotEmpty() && seen.size < MAX_LISTS && SystemClock.elapsedRealtime() < deadline) {
            val url = pending.removeFirst()
            if (!seen.add(url)) continue
            val statements = load(url, deadline) ?: continue
            for (i in 0 until statements.length()) {
                val statement = statements.optJSONObject(i) ?: continue
                if (statement.has("include")) {
                    if (pending.size < MAX_LISTS) includeUrl(statement)?.let(pending::add)
                    continue
                }
                val target = statement.optJSONObject("target") ?: continue
                if (target.optString("namespace") != "android_app" || target.optString("package_name") != app) continue
                if (!statement.optJSONArray("relation").strings().any { it == LOGIN_CREDS }) continue
                for (fingerprint in target.optJSONArray("sha256_cert_fingerprints").strings()) {
                    approved.add(fingerprint.uppercase())
                }
                if (approved.containsAll(fingerprints)) return true
            }
        }
        return false
    }

    private fun includeUrl(statement: JSONObject): URI? {
        val url = runCatching { URI(statement.getString("include")) }.getOrNull() ?: return null
        return url.takeIf { it.scheme == "https" && it.host != null && it.userInfo == null &&
            it.fragment == null && (it.port == -1 || it.port in 1..65535) }
    }

    companion object {
        private const val MAX_LISTS = 10
        private const val LOGIN_CREDS = "delegate_permission/common.get_login_creds"
        private val label = Regex("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")

        /** An RP ID is a domain name, never a URL, IP address, authority or path. */
        fun validHost(rpId: String): Boolean {
            if (rpId.length !in 1..253) return false
            val labels = rpId.split('.')
            return labels.size >= 2 && labels.all(label::matches) && labels.last().any { it.isLetter() }
        }
    }
}

private fun JSONArray?.strings(): Sequence<String> = sequence {
    val list = this@strings ?: return@sequence
    for (i in 0 until list.length()) (list.opt(i) as? String)?.let { yield(it) }
}

private const val MAX_STATEMENT_BYTES = 256 * 1024

/** Read a bounded statement list directly from its HTTPS publisher. */
private fun fetchStatements(url: URI, deadline: Long): JSONArray? {
    val connection = url.toURL().openConnection() as HttpsURLConnection
    return try {
        val remaining = (deadline - SystemClock.elapsedRealtime()).coerceIn(1, 2500).toInt()
        connection.connectTimeout = remaining
        connection.readTimeout = remaining
        connection.instanceFollowRedirects = false
        connection.useCaches = false
        connection.setRequestProperty("Accept", "application/json")
        connection.setRequestProperty("Cookie", "")
        connection.setRequestProperty("Authorization", "")
        if (connection.responseCode != 200 ||
            !connection.contentType.orEmpty().substringBefore(';').trim().equals("application/json", true) ||
            connection.contentLengthLong > MAX_STATEMENT_BYTES) return null
        connection.inputStream.use { input ->
            val bytes = ByteArrayOutputStream()
            val buffer = ByteArray(8192)
            while (SystemClock.elapsedRealtime() < deadline) {
                val count = input.read(buffer)
                if (count < 0) return JSONArray(bytes.toString("UTF-8"))
                if (bytes.size() + count > MAX_STATEMENT_BYTES) return null
                bytes.write(buffer, 0, count)
            }
            null
        }
    } catch (_: IOException) {
        null
    } catch (_: JSONException) {
        null
    } finally {
        connection.disconnect()
    }
}
