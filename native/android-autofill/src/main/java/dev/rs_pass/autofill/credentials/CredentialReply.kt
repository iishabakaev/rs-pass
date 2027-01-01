package dev.rs_pass.autofill.credentials

import android.content.Intent
import android.content.Context
import android.os.Build
import androidx.annotation.RequiresApi
import androidx.credentials.Credential
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PasswordCredential
import androidx.credentials.PublicKeyCredential
import androidx.credentials.provider.PendingIntentHandler
import dev.rs_pass.autofill.unlock.UnlockRequest
import dev.rs_pass.ffi.CredentialSelection
import dev.rs_pass.ffi.Target
import dev.rs_pass.ffi.UnlockedAccount
import org.json.JSONObject
import java.net.URI

/** Credential Manager answer of the unlock activity: a password or a passkey assertion. */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
object CredentialReply {
    fun discover(context: Context, intent: Intent, selected: UnlockRequest, account: UnlockedAccount): Intent {
        val begin = checkNotNull(PendingIntentHandler.retrieveBeginGetCredentialRequest(intent))
        val app = checkNotNull(begin.callingAppInfo)
        val entries = CredentialEntries(context)
        require(entries.target(app) == selected.target)
        val response = entries.response(begin, app, account)
        return Intent().also { PendingIntentHandler.setBeginGetCredentialResponse(it, response) }
    }

    fun answer(
        context: Context, intent: Intent, request: UnlockRequest, account: UnlockedAccount, requireActive: () -> Unit,
    ): Intent {
        val provider = checkNotNull(PendingIntentHandler.retrieveProviderGetCredentialRequest(intent))
        val origin = BrowserOrigin.trusted(context, provider.callingAppInfo)
        val target = origin?.let { Target.Web(it) } ?: Target.App(provider.callingAppInfo.packageName)
        require(target == request.target)
        val credential: Credential = if (request.credentialId.isEmpty()) {
            val selection = request.selection(context, account)
            requireActive()
            val login = account.login(selection, request.target)
            PasswordCredential(login.username, login.password)
        } else {
            val host = origin?.let { URI(it).host }
            val option = provider.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().first {
                PasskeyRequest(it.requestJson, host).accepts(request.rpId, request.credentialId)
            }
            val caller = checkNotNull(PasskeyCaller.resolve(
                context, provider.callingAppInfo, JSONObject(option.requestJson), false, option.clientDataHash,
            ))
            require(caller.target == request.target && caller.rpId == request.rpId)
            val selection = request.selection(context, account)
            requireActive()
            passkey(account, request, selection, caller)
        }
        return Intent().also {
            PendingIntentHandler.setGetCredentialResponse(it, GetCredentialResponse(credential))
        }
    }

    private fun passkey(
        account: UnlockedAccount,
        request: UnlockRequest,
        selection: CredentialSelection,
        caller: PasskeyCaller,
    ): PublicKeyCredential {
        val assertion = account.passkeyAssertion(
            selection,
            request.credentialId,
            request.rpId,
            caller.hash,
            true,
        )
        val response = JSONObject()
            .put("authenticatorData", PasskeyRequest.encode(assertion.authenticatorData))
            .put("signature", PasskeyRequest.encode(assertion.signature))
        response.put("clientDataJSON", caller.encodedClientData)
        if (assertion.userHandle.isNotEmpty()) {
            response.put("userHandle", PasskeyRequest.encode(assertion.userHandle))
        }
        val id = PasskeyRequest.encode(assertion.credentialId)
        val json = JSONObject()
            .put("id", id)
            .put("rawId", id)
            .put("type", "public-key")
            .put("authenticatorAttachment", "platform")
            .put("response", response)
            .put("clientExtensionResults", JSONObject())
        return PublicKeyCredential(json.toString())
    }
}
