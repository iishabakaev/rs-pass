package dev.rs_pass.autofill.credentials

import android.content.Context
import android.content.pm.PackageManager
import android.os.Bundle
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import dev.rs_pass.ffi.Target
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.net.URI
import java.security.MessageDigest

@RunWith(AndroidJUnit4::class)
@SdkSuppress(minSdkVersion = 34)
class CredentialEntriesTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val signer = checkNotNull(context.packageManager.getPackageInfo(
        context.packageName, PackageManager.GET_SIGNING_CERTIFICATES,
    ).signingInfo)
    private val app = CallingAppInfo(context.packageName, signer)
    private val target = Target.App(context.packageName)
    private val get = JSONObject("""{"rpId":"example.test","challenge":"AQID"}""")
    private val digest = sha256(signer.apkContentsSigners.single().toByteArray())
    private val fingerprint = digest.joinToString(":") { "%02X".format(it.toInt() and 255) }

    @Test
    fun relatedOriginUsesBrowserAuthorizedRpAndActualBrowserHash() {
        val origin = "https://accounts.example.org"
        val hash = ByteArray(32) { it.toByte() }
        val caller = checkNotNull(PasskeyCaller.browser(origin, get, false, hash))
        assertEquals("example.test", caller.rpId)
        assertArrayEquals(hash, caller.hash)
        assertEquals("", caller.encodedClientData)
        for (bad in listOf(null, ByteArray(0), ByteArray(31), ByteArray(33))) {
            assertNull(PasskeyCaller.browser(origin, get, false, bad))
        }
    }

    @Test
    fun nativeDiscoveryAndBothCeremoniesBindRpToPackageAndCurrentSigner() {
        val links = statements()
        val option = BeginGetPublicKeyCredentialOption(Bundle(), "passkey", get.toString(), null)
        val entries = CredentialEntries(context, links)
        assertEquals(Target.Web("https://example.test"), entries.lookupTarget(option, app, target))
        val password = BeginGetPasswordOption(emptySet(), Bundle(), "password")
        assertEquals(target, entries.lookupTarget(password, app, target))

        for (create in listOf(false, true)) {
            val options = JSONObject(get.toString()).put("rp", JSONObject().put("id", "example.test"))
            val caller = checkNotNull(PasskeyCaller.resolve(context, app, options, create, null, links))
            val bytes = PasskeyRequest.decode(caller.encodedClientData)
            assertArrayEquals(sha256(bytes), caller.hash)
            val client = JSONObject(bytes.toString(Charsets.UTF_8))
            assertEquals(if (create) "webauthn.create" else "webauthn.get", client.getString("type"))
            assertEquals("AQID", client.getString("challenge"))
            assertEquals("android:apk-key-hash:${PasskeyRequest.encode(digest)}", client.getString("origin"))
            assertEquals(context.packageName, client.getString("androidPackageName"))
            assertFalse(client.getBoolean("crossOrigin"))
        }
    }

    @Test
    fun unrelatedAppCertificateRelationOrClaimedBrowserOriginCannotAuthorizePasskeys() {
        val option = BeginGetPublicKeyCredentialOption(Bundle(), "passkey", get.toString(), null)
        for (links in listOf(statements("00:11"), statements(relation = "delegate_permission/common.handle_all_urls"))) {
            assertNull(CredentialEntries(context, links).lookupTarget(option, app, target))
        }
        val other = CallingAppInfo("dev.rs_pass.other", signer)
        assertNull(PasskeyCaller.resolve(context, other, get, false, null, statements()))
        val claimed = CallingAppInfo(context.packageName, signer, "https://example.test")
        assertNull(PasskeyCaller.resolve(context, claimed, get, false, ByteArray(32), statements()))
        assertNull(PasskeyCaller.resolve(context, app, get, false, ByteArray(32), statements()))
        assertNull(PasskeyCaller.resolve(context, app, JSONObject(get.toString()).put("rpId", "other.test"),
            false, null, statements()))
    }

    @Test
    fun verificationStopsAtInsecureIncludesAndRechecksRevokedAssociations() {
        val fetched = mutableListOf<URI>()
        val root = URI("https://example.test/.well-known/assetlinks.json")
        val broken = AssetLinks { uri, _ ->
            fetched += uri
            JSONArray().put(JSONObject().put("include", "http://example.test/other.json"))
                .put(JSONObject().put("include", root.toString()))
        }
        for (invalid in listOf("https://example.test", "example.test:80", "example.test/path", "127.0.0.1")) {
            assertFalse(broken.permits(invalid, context.packageName, setOf(fingerprint)))
        }
        assertTrue(fetched.isEmpty())
        assertFalse(broken.permits("example.test", context.packageName, setOf(fingerprint)))
        assertEquals(listOf(root), fetched)
        val option = BeginGetPublicKeyCredentialOption(Bundle(), "passkey", get.toString(), null)
        assertEquals(Target.Web("https://example.test"), CredentialEntries(context, statements()).lookupTarget(option, app, target))
        assertNull(PasskeyCaller.resolve(context, app, get, false, null, broken))
    }

    private fun statements(
        cert: String = fingerprint, relation: String = "delegate_permission/common.get_login_creds",
    ) = AssetLinks { uri, _ ->
        when (uri) {
            URI("https://example.test/.well-known/assetlinks.json") ->
                JSONArray().put(JSONObject().put("include", "https://links.example.test/apps.json"))
            URI("https://links.example.test/apps.json") -> JSONArray().put(JSONObject()
                .put("relation", JSONArray().put(relation))
                .put("target", JSONObject().put("namespace", "android_app")
                    .put("package_name", context.packageName)
                    .put("sha256_cert_fingerprints", JSONArray().put(cert))))
            else -> null
        }
    }

    private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
}
