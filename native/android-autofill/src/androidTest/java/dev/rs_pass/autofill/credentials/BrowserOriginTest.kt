package dev.rs_pass.autofill.credentials

import android.content.Context
import android.content.pm.PackageManager
import android.content.pm.SigningInfo
import androidx.credentials.provider.CallingAppInfo
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import java.security.MessageDigest

@RunWith(AndroidJUnit4::class)
@SdkSuppress(minSdkVersion = 34)
class BrowserOriginTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()

    @Test
    fun productionPinsRejectUnknownPackageAndBrowserWithWrongSigner() {
        val signing = signingInfo()
        val unknown = CallingAppInfo(context.packageName, signing, ORIGIN)
        val impersonatedBrowser = CallingAppInfo("com.android.chrome", signing, ORIGIN)

        assertNull(BrowserOrigin.trusted(context, unknown))
        assertNull(BrowserOrigin.trusted(context, impersonatedBrowser))
    }

    @Test
    fun originRequiresBothPinnedPackageAndActualApkCertificate() {
        val signing = signingInfo()
        val allowlist = allowlist(signing)
        val trusted = CallingAppInfo(context.packageName, signing, ORIGIN)
        val otherPackage = CallingAppInfo("dev.rs_pass.untrusted", signing, ORIGIN)
        val noOrigin = CallingAppInfo(context.packageName, signing, null)

        assertEquals(ORIGIN, BrowserOrigin.trusted(trusted, allowlist))
        assertNull(BrowserOrigin.trusted(otherPackage, allowlist))
        assertNull(BrowserOrigin.trusted(noOrigin, allowlist))
    }

    private fun signingInfo(): SigningInfo = checkNotNull(context.packageManager.getPackageInfo(
        context.packageName,
        PackageManager.GET_SIGNING_CERTIFICATES,
    ).signingInfo)

    private fun allowlist(signing: SigningInfo): String {
        val signatures = JSONArray()
        for (certificate in signing.apkContentsSigners) {
            val hash = MessageDigest.getInstance("SHA-256").digest(certificate.toByteArray())
            val fingerprint = hash.joinToString(":") { "%02X".format(it.toInt() and 0xff) }
            signatures.put(JSONObject().put("build", "release").put("cert_fingerprint_sha256", fingerprint))
        }
        val app = JSONObject().put("type", "android").put("info", JSONObject()
            .put("package_name", context.packageName).put("signatures", signatures))
        return JSONObject().put("apps", JSONArray().put(app)).toString()
    }

    companion object {
        private const val ORIGIN = "https://login.example.test"
    }
}
