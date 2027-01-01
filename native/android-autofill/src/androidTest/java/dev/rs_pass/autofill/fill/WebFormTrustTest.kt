package dev.rs_pass.autofill.fill

import androidx.test.ext.junit.runners.AndroidJUnit4
import dev.rs_pass.autofill.credentials.AssetLinks
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class WebFormTrustTest {
    @Test
    fun onlyPinnedBrowsersOrAppsDelegatedByTheLoginSiteAndItsBaseDomainMayUseWebFields() {
        val app = "com.example.app"
        val parent = "example.co.uk"
        val site = "login.$parent"
        val grant = JSONArray().put(JSONObject()
            .put("target", JSONObject().put("namespace", "android_app").put("package_name", app)
                .put("sha256_cert_fingerprints", JSONArray().put("SIGNER")))
            .put("relation", JSONArray().put("delegate_permission/common.get_login_creds")))
        fun trust(domains: Set<String>, current: Set<String> = setOf("SIGNER"), pins: Set<String> = emptySet()) =
            WebFormTrust({ current }, { pins }, AssetLinks { url, _ ->
                grant.takeIf { url.host in domains }
            }, { parent })
        val origin = "https://$site"
        assertTrue(trust(setOf(site, parent)).permits(app, origin))
        assertFalse(trust(setOf(site)).permits(app, origin))
        assertFalse(trust(setOf(parent)).permits(app, origin))
        assertFalse(trust(setOf(site, parent), setOf("OTHER")).permits(app, origin))
        assertFalse(trust(setOf(site, parent)).permits("com.example.other", origin))
        assertFalse(trust(setOf(site, parent)).permits(app, "$origin:8443"))
        assertFalse(trust(setOf(site, parent)).permits(app, "http://$site"))
        assertTrue(trust(emptySet(), pins = setOf("SIGNER")).permits(app, origin))
        assertFalse(trust(emptySet(), current = emptySet(), pins = setOf("SIGNER")).permits(app, origin))
        assertFalse(trust(emptySet(), current = setOf("SIGNER", "OTHER"), pins = setOf("SIGNER")).permits(app, origin))
    }

    @Test
    fun frameworkAuthorityPreservesSchemeAndPort() {
        assertEquals("https://example.test", WebFormTrust.origin("https", "Example.Test:443"))
        assertEquals("https://example.test:8443", WebFormTrust.origin("https", "Example.Test:8443"))
        assertEquals("http://localhost", WebFormTrust.origin("HTTP", "localhost"))
        assertNull(WebFormTrust.origin(null, "example.test"))
        assertNull(WebFormTrust.origin("file", "example.test"))
        for (domain in listOf("user@example.test", "example.test/", "example.test:", "example.test#origin")) {
            assertNull(WebFormTrust.origin("https", domain))
        }
    }
}
