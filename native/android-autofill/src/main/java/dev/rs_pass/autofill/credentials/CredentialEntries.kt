package dev.rs_pass.autofill.credentials

import android.content.Context
import android.os.Build
import android.util.Base64
import androidx.annotation.RequiresApi
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginGetCredentialOption
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.CredentialEntry
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.PublicKeyCredentialEntry
import dev.rs_pass.autofill.AccountFiles
import dev.rs_pass.autofill.R
import dev.rs_pass.autofill.LockedSuggestions
import dev.rs_pass.autofill.displayTitle
import dev.rs_pass.autofill.unlock.UnlockRequest
import dev.rs_pass.ffi.CredentialKind
import dev.rs_pass.ffi.Suggestion
import dev.rs_pass.ffi.Target
import dev.rs_pass.ffi.UnlockedAccount
import org.json.JSONObject
import java.net.URI

/** Entries per requested option; each opens the unlock activity, which answers the OS. */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
internal class CredentialEntries(private val context: Context, private val links: AssetLinks = AssetLinks()) {
    private var requestCode = 1000

    fun response(
        request: BeginGetCredentialRequest, app: CallingAppInfo, account: UnlockedAccount? = null,
    ): BeginGetCredentialResponse {
        val target = target(app)
        val profile = AccountFiles(context).personalVaultId() ?: return BeginGetCredentialResponse()
        if (account != null && account.personalVaultId() != profile) return BeginGetCredentialResponse()
        var needsUnlock = false
        val entries = request.beginGetCredentialOptions.flatMap { option ->
            if (option !is BeginGetPublicKeyCredentialOption && option !is BeginGetPasswordOption) return@flatMap emptyList()
            val lookup = lookupTarget(option, app, target) ?: return@flatMap emptyList()
            val suggestions = account?.suggestions(lookup) ?: LockedSuggestions.load(context, lookup)
            if (account == null) needsUnlock = true
            entries(option, suggestions.orEmpty(), target, profile, account == null)
        }
        val actions = if (needsUnlock) {
            val unlock = UnlockRequest(UnlockRequest.Mode.DiscoverCredentials, target, profile = profile)
            listOf(AuthenticationAction(context.getString(R.string.unlock_to_fill), intent(unlock)))
        } else emptyList()
        if (AccountFiles(context).personalVaultId() != profile) return BeginGetCredentialResponse()
        return BeginGetCredentialResponse(entries, authenticationActions = actions)
    }

    internal fun lookupTarget(option: BeginGetCredentialOption, app: CallingAppInfo, target: Target): Target? {
        if (option !is BeginGetPublicKeyCredentialOption) return target
        val caller = PasskeyCaller.resolve(context, app, JSONObject(option.requestJson), false, option.clientDataHash, links)
            ?: return null
        return Target.Web("https://${caller.rpId}")
    }

    private fun entries(
        option: BeginGetCredentialOption,
        suggestions: List<Suggestion>,
        target: Target,
        profile: String,
        fromLocked: Boolean,
    ): List<CredentialEntry> = when (option) {
        is BeginGetPasswordOption -> suggestions
            .filter { it.kind == CredentialKind.PASSWORD }
            .map { s ->
                val request = UnlockRequest(
                    UnlockRequest.Mode.Credential, target, s.vaultId, s.itemId,
                    profile = profile, username = s.username, fromLocked = fromLocked,
                )
                PasswordCredentialEntry.Builder(context, s.username.ifEmpty { s.title }, intent(request), option)
                    .setDisplayName(s.displayTitle(suggestions))
                    .build()
            }
        is BeginGetPublicKeyCredentialOption -> {
            val wanted = PasskeyRequest(option.requestJson, (target as? Target.Web)?.let { URI(it.url).host })
            suggestions
                .filter { it.kind == CredentialKind.PASSKEY && wanted.accepts(it.rpId, it.credentialId) }
                .map { s ->
                    val request = UnlockRequest(
                        UnlockRequest.Mode.Credential,
                        target,
                        s.vaultId,
                        s.itemId,
                        credentialId = s.credentialId,
                        rpId = s.rpId,
                        profile = profile, username = s.username, fromLocked = fromLocked,
                    )
                    PublicKeyCredentialEntry.Builder(context, s.username.ifEmpty { s.title }, intent(request), option)
                        .setDisplayName(s.displayTitle(suggestions))
                        .build()
                }
        }
        else -> emptyList()
    }

    private fun intent(request: UnlockRequest) = request.pendingIntent(context, requestCode++)

    internal fun target(app: CallingAppInfo): Target =
        BrowserOrigin.trusted(context, app)?.let { Target.Web(it) } ?: Target.App(app.packageName)
}

/** RP ID and allowed credential ids of a WebAuthn get request (`requestJson`). */
internal class PasskeyRequest(json: String, defaultRpId: String? = null) {
    private val request = JSONObject(json)
    val rpId: String = request.optString("rpId", defaultRpId.orEmpty())
    private val allowed: List<ByteArray> = request.optJSONArray("allowCredentials")?.let { list ->
        (0 until list.length()).map { index ->
            val descriptor = list.getJSONObject(index)
            require(descriptor.getString("type") == "public-key")
            binary(descriptor.getString("id"))
        }
    }.orEmpty()

    fun accepts(rpId: String, credentialId: ByteArray) =
        rpId == this.rpId && (allowed.isEmpty() || allowed.any { it.contentEquals(credentialId) })

    companion object {
        private const val FLAGS = Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP

        fun binary(text: String): ByteArray {
            require(text.isNotEmpty())
            val bytes = decode(text)
            require(encode(bytes) == text)
            return bytes
        }

        fun decode(text: String): ByteArray = Base64.decode(text, FLAGS)

        fun encode(bytes: ByteArray): String = Base64.encodeToString(bytes, FLAGS)
    }
}
