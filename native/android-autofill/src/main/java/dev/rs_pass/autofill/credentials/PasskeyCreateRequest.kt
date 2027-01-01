package dev.rs_pass.autofill.credentials

import android.content.Context
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.provider.ProviderCreateCredentialRequest
import dev.rs_pass.autofill.credentials.PasskeyRequest.Companion.binary
import dev.rs_pass.ffi.PasskeyCreation
import dev.rs_pass.ffi.Registration
import dev.rs_pass.ffi.Target
import org.json.JSONObject

/** OS WebAuthn options mapped to the shared placement and creation API. */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
internal class PasskeyCreateRequest(json: String, private val caller: PasskeyCaller) {
    val creation: PasskeyCreation
    private val credProps: Boolean

    init {
        val request = JSONObject(json)
        binary(request.getString("challenge"))
        val user = request.getJSONObject("user")
        val handle = binary(user.getString("id"))
        require(handle.size in 1..64)
        val params = request.getJSONArray("pubKeyCredParams")
        val algorithms = (0 until params.length()).map { params.getJSONObject(it) }
            .filter { it.getString("type") == "public-key" }
            .map { it.getLong("alg") }
        require(algorithms.any { it == -7L || it == -8L || it == -19L })
        val excluded = request.optJSONArray("excludeCredentials")?.let { list ->
            (0 until list.length()).map { i ->
                val credential = list.getJSONObject(i)
                require(credential.getString("type") == "public-key")
                binary(credential.getString("id"))
            }
        }.orEmpty()
        val verification = request.optJSONObject("authenticatorSelection")
            ?.optString("userVerification", "preferred") ?: "preferred"
        require(verification in listOf("required", "preferred", "discouraged"))
        val rp = caller.rpId
        creation = PasskeyCreation(rp, user.getString("name"), handle, algorithms, excluded, verification == "required")
        credProps = request.optJSONObject("extensions")?.optBoolean("credProps", false) ?: false
    }

    fun response(made: Registration): CreatePublicKeyCredentialResponse {
        val id = PasskeyRequest.encode(made.credentialId)
        val extensions = JSONObject()
        if (credProps) extensions.put("credProps", JSONObject().put("rk", true))
        val json = JSONObject()
            .put("id", id)
            .put("rawId", id)
            .put("type", "public-key")
            .put("authenticatorAttachment", "platform")
            .put("response", JSONObject()
                .put("clientDataJSON", caller.encodedClientData)
                .put("attestationObject", PasskeyRequest.encode(made.attestationObject))
                .put("transports", org.json.JSONArray().put("internal")))
            .put("clientExtensionResults", extensions)
        return CreatePublicKeyCredentialResponse(json.toString())
    }

    companion object {
        fun interactive(
            context: Context,
            provider: ProviderCreateCredentialRequest,
            selectedTarget: Target,
            selectedRp: String,
        ): PasskeyCreateRequest {
            val options = provider.callingRequest as? CreatePublicKeyCredentialRequest
                ?: error("not a public key request")
            require(!options.isConditional)
            val caller = checkNotNull(PasskeyCaller.resolve(
                context, provider.callingAppInfo, JSONObject(options.requestJson), true, options.clientDataHash,
            ))
            require(caller.target == selectedTarget && (selectedRp.isEmpty() || caller.rpId == selectedRp))
            return PasskeyCreateRequest(options.requestJson, caller)
        }
    }
}
