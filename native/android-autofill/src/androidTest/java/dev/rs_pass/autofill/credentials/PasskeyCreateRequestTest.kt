package dev.rs_pass.autofill.credentials

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.PublicKeyCredential
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.ProviderCreateCredentialRequest
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import dev.rs_pass.ffi.Registration
import dev.rs_pass.ffi.Target
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
@SdkSuppress(minSdkVersion = 34)
class PasskeyCreateRequestTest {
    @Test
    fun browserOptionsKeepUserAlgorithmsExclusionsAndVerification() {
        val options = options()
            .put("pubKeyCredParams", JSONArray()
                .put(JSONObject().put("type", "public-key").put("alg", -257))
                .put(JSONObject().put("type", "public-key").put("alg", -7)))
            .put("excludeCredentials", JSONArray().put(JSONObject()
                .put("type", "public-key")
                .put("id", PasskeyRequest.encode(byteArrayOf(9, 8, 7)))))
            .put("authenticatorSelection", JSONObject().put("userVerification", "required"))
        val creation = request(options).creation

        assertEquals("example.test", creation.rpId)
        assertEquals("ann", creation.userName)
        assertArrayEquals(byteArrayOf(1, 2, 3), creation.userHandle)
        assertEquals(listOf(-257L, -7L), creation.algorithms)
        assertEquals(1, creation.excludedCredentialIds.size)
        assertArrayEquals(byteArrayOf(9, 8, 7), creation.excludedCredentialIds.single())
        assertTrue(creation.userVerificationRequired)

        val defaults = request(options().also { it.getJSONObject("rp").remove("id") }).creation
        assertEquals("login.example.test", defaults.rpId)
        assertFalse(defaults.userVerificationRequired)
        assertFalse(request(options().put("authenticatorSelection", JSONObject()
            .put("userVerification", "discouraged"))).creation.userVerificationRequired)
    }

    @Test
    fun malformedBinaryFieldsNeverReachCreation() {
        for (challenge in listOf("", "AQ==", "a+b", "a/b", "A", "AR")) {
            assertThrows(IllegalArgumentException::class.java) {
                request(options().put("challenge", challenge))
            }
        }
        assertThrows(IllegalArgumentException::class.java) {
            request(options().also { it.getJSONObject("user").put("id", "%") })
        }
        assertThrows(IllegalArgumentException::class.java) {
            request(options().put("excludeCredentials", JSONArray().put(JSONObject()
                .put("type", "public-key").put("id", "AQ=="))))
        }
    }

    @Test
    fun unsupportedAlgorithmsAndInvalidUserParametersAreRejected() {
        for (algorithm in listOf(-8L, -19L)) {
            val choice = JSONArray().put(JSONObject().put("type", "public-key").put("alg", algorithm))
            assertEquals(listOf(algorithm), request(options().put("pubKeyCredParams", choice)).creation.algorithms)
        }
        val unsupported = listOf(
            JSONArray(),
            JSONArray().put(JSONObject().put("type", "public-key").put("alg", -257)),
            JSONArray().put(JSONObject().put("type", "other").put("alg", -7)),
        )
        for (params in unsupported) {
            assertThrows(IllegalArgumentException::class.java) {
                request(options().put("pubKeyCredParams", params))
            }
        }
        for (size in listOf(0, 65)) {
            assertThrows(IllegalArgumentException::class.java) {
                request(options().also {
                    it.getJSONObject("user").put("id", PasskeyRequest.encode(ByteArray(size)))
                })
            }
        }
        assertThrows(IllegalArgumentException::class.java) {
            request(options().put("authenticatorSelection", JSONObject()
                .put("userVerification", "unknown")))
        }
        assertThrows(IllegalArgumentException::class.java) {
            request(options().put("excludeCredentials", JSONArray().put(JSONObject()
                .put("type", "other").put("id", "AQ"))))
        }
    }

    @Test
    fun browserRequestRequiresHashAndSecureWebOrigin() {
        for (hash in listOf(null, ByteArray(0), ByteArray(31), ByteArray(33))) {
            assertThrows(IllegalArgumentException::class.java) {
                request(options(), ORIGIN, hash)
            }
        }
        for (origin in listOf("android:apk-key-hash:abc", "http://example.test", "file:///login")) {
            assertThrows(IllegalArgumentException::class.java) {
                request(options(), origin)
            }
        }
        request(options(), "http://localhost:8765")
    }

    @Test
    fun browserRegistrationResponseKeepsPlaceholderAndRequestedCredentialProperties() {
        val made = Registration(byteArrayOf(3, 2, 1), byteArrayOf(5, 6, 7))
        val options = options().put("extensions", JSONObject().put("credProps", true))
        val answer = responseJson(request(options), made)

        assertEquals("AwIB", answer.getString("id"))
        assertEquals(answer.getString("id"), answer.getString("rawId"))
        assertEquals("public-key", answer.getString("type"))
        assertEquals("platform", answer.getString("authenticatorAttachment"))
        val attestation = answer.getJSONObject("response")
        assertEquals("", attestation.getString("clientDataJSON"))
        assertArrayEquals(made.attestationObject, PasskeyRequest.decode(attestation.getString("attestationObject")))
        assertEquals("internal", attestation.getJSONArray("transports").getString(0))
        assertTrue(answer.getJSONObject("clientExtensionResults").getJSONObject("credProps").getBoolean("rk"))
        assertEquals(0, responseJson(request(), made).getJSONObject("clientExtensionResults").length())
    }

    @Test
    fun interactiveProviderEntryRejectsConditionalRequests() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val signingInfo = checkNotNull(context.packageManager.getPackageInfo(
            context.packageName,
            PackageManager.GET_SIGNING_CERTIFICATES,
        ).signingInfo)
        val browser = CallingAppInfo("com.android.chrome", signingInfo, ORIGIN)
        val json = options().toString()
        val conditional = ProviderCreateCredentialRequest(
            CreatePublicKeyCredentialRequest(json, clientDataHash = ByteArray(32), isConditional = true),
            browser,
        )

        assertThrows(IllegalArgumentException::class.java) {
            PasskeyCreateRequest.interactive(context, conditional, Target.Web(ORIGIN), "example.test")
        }
    }

    private fun responseJson(request: PasskeyCreateRequest, made: Registration): JSONObject {
        val result = Intent().also { PendingIntentHandler.setCreateCredentialResponse(it, request.response(made)) }
        val response = PendingIntentHandler.retrieveCreateCredentialResponse(
            PublicKeyCredential.TYPE_PUBLIC_KEY_CREDENTIAL,
            result,
        ) as CreatePublicKeyCredentialResponse
        return JSONObject(response.registrationResponseJson)
    }

    private fun request(options: JSONObject = options(), origin: String = ORIGIN, hash: ByteArray? = ByteArray(32)) =
        PasskeyCreateRequest(options.toString(), requireNotNull(PasskeyCaller.browser(origin, options, true, hash)))

    private fun options() = JSONObject()
        .put("rp", JSONObject().put("id", "example.test").put("name", "Example"))
        .put("user", JSONObject().put("id", "AQID").put("name", "ann").put("displayName", "Ann"))
        .put("challenge", "BAUG")
        .put("pubKeyCredParams", JSONArray().put(JSONObject().put("type", "public-key").put("alg", -7)))

    companion object {
        private const val ORIGIN = "https://login.example.test"
    }
}
