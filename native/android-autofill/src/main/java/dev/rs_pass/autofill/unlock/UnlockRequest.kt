package dev.rs_pass.autofill.unlock

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.autofill.AutofillId
import androidx.core.content.IntentCompat
import dev.rs_pass.autofill.LockedSuggestions
import dev.rs_pass.ffi.CredentialSelection
import dev.rs_pass.ffi.Target
import dev.rs_pass.ffi.UnlockedAccount

/** What [UnlockActivity] answers after unlock (intent extras; no secrets). */
class UnlockRequest(
    val mode: Mode,
    val target: Target,
    val vaultId: String = "",
    val itemId: String = "",
    val usernameIds: ArrayList<AutofillId> = arrayListOf(),
    val passwordIds: ArrayList<AutofillId> = arrayListOf(),
    val codeIds: ArrayList<AutofillId> = arrayListOf(),
    /** Passkey entries only. */
    val credentialId: ByteArray = ByteArray(0),
    val rpId: String = "",
    val saveId: String = "",
    val saveState: Bundle? = null,
    val profile: String? = null,
    private val username: String? = null,
    private val fromLocked: Boolean = true,
) {
    enum class Mode {
        /** Autofill dataset of one picked login. */
        Dataset,

        /** Autofill response with the locked suggestions (no locked index yet). */
        Response,

        /** Autofill response with the one-time codes of the matching logins. */
        Codes,

        /** Authenticate a dataset on a mixed form, then fill only the selected field group. */
        PickCode, PickLogin,

        /** Save or update the login of `FillService.onSaveRequest` (values in [PendingSave]). */
        Save,

        /** Credential Manager entry (password or passkey); the request comes from the OS. */
        Credential,

        /** Populate Credential Manager entries after an explicit unlock. */
        DiscoverCredentials,

        /** New passkey; the complete request and caller identity come from the OS. */
        CreatePasskey,
    }

    fun selection(context: Context, account: UnlockedAccount): CredentialSelection {
        require(!profile.isNullOrEmpty() && profile == account.personalVaultId())
        if (fromLocked) require(LockedSuggestions.available(context, vaultId))
        return CredentialSelection(vaultId, itemId, requireNotNull(username), fromLocked)
    }

    /** Separate pending intents keep concurrent field choices bound to their original request. */
    fun pendingIntent(context: Context, requestCode: Int): PendingIntent {
        val intent = Intent(context, UnlockActivity::class.java)
            .putExtra(MODE, mode.name)
            .putExtra(TARGET_KIND, if (target is Target.Web) WEB else APP)
            .putExtra(TARGET_VALUE, targetValue(target))
            .putExtra(VAULT, vaultId)
            .putExtra(ITEM, itemId)
            .putExtra(PROFILE, profile)
            .putExtra(USERNAME, username)
            .putExtra(FROM_LOCKED, fromLocked)
            .putParcelableArrayListExtra(USERNAMES, usernameIds)
            .putParcelableArrayListExtra(PASSWORDS, passwordIds)
            .putParcelableArrayListExtra(CODES, codeIds)
            .putExtra(CREDENTIAL_ID, credentialId)
            .putExtra(RP_ID, rpId)
            .putExtra(SAVE_ID, saveId)
            .putExtra(SAVE_STATE, saveState)
        if (mode in setOf(Mode.Dataset, Mode.PickLogin, Mode.PickCode, Mode.Credential, Mode.DiscoverCredentials)) {
            intent.action = "dev.rs_pass.unlock.${java.util.UUID.randomUUID()}"
        }
        val mutability = when {
            mode == Mode.Save -> PendingIntent.FLAG_IMMUTABLE
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> PendingIntent.FLAG_MUTABLE
            else -> 0
        }
        return PendingIntent.getActivity(
            context,
            requestCode,
            intent,
            PendingIntent.FLAG_CANCEL_CURRENT or mutability,
        )
    }

    companion object {
        private const val MODE = "dev.rs_pass.unlock.MODE"
        private const val TARGET_KIND = "dev.rs_pass.unlock.TARGET_KIND"
        private const val TARGET_VALUE = "dev.rs_pass.unlock.TARGET"
        private const val VAULT = "dev.rs_pass.unlock.VAULT"
        private const val ITEM = "dev.rs_pass.unlock.ITEM"
        private const val PROFILE = "dev.rs_pass.unlock.PROFILE"
        private const val USERNAME = "dev.rs_pass.unlock.USERNAME"
        private const val FROM_LOCKED = "dev.rs_pass.unlock.FROM_LOCKED"
        private const val USERNAMES = "dev.rs_pass.unlock.USERNAMES"
        private const val PASSWORDS = "dev.rs_pass.unlock.PASSWORDS"
        private const val CODES = "dev.rs_pass.unlock.CODES"
        private const val CREDENTIAL_ID = "dev.rs_pass.unlock.CREDENTIAL_ID"
        private const val RP_ID = "dev.rs_pass.unlock.RP_ID"
        private const val SAVE_ID = "dev.rs_pass.unlock.SAVE_ID"
        private const val SAVE_STATE = "dev.rs_pass.unlock.SAVE_STATE"
        private const val WEB = "web"
        private const val APP = "app"

        fun from(intent: Intent): UnlockRequest? {
            val mode = intent.getStringExtra(MODE)?.let(Mode::valueOf) ?: return null
            val value = intent.getStringExtra(TARGET_VALUE) ?: return null
            val target = when (intent.getStringExtra(TARGET_KIND)) {
                WEB -> Target.Web(value)
                APP -> Target.App(value)
                else -> return null
            }
            return UnlockRequest(
                mode,
                target,
                intent.getStringExtra(VAULT).orEmpty(),
                intent.getStringExtra(ITEM).orEmpty(),
                ids(intent, USERNAMES),
                ids(intent, PASSWORDS),
                ids(intent, CODES),
                intent.getByteArrayExtra(CREDENTIAL_ID) ?: ByteArray(0),
                intent.getStringExtra(RP_ID).orEmpty(),
                intent.getStringExtra(SAVE_ID).orEmpty(),
                intent.getBundleExtra(SAVE_STATE),
                intent.getStringExtra(PROFILE),
                intent.getStringExtra(USERNAME),
                intent.getBooleanExtra(FROM_LOCKED, true),
            )
        }

        private fun ids(intent: Intent, key: String): ArrayList<AutofillId> =
            IntentCompat.getParcelableArrayListExtra(intent, key, AutofillId::class.java)
                ?: arrayListOf()

        private fun targetValue(target: Target) = when (target) {
            is Target.Web -> target.url
            is Target.App -> target.`package`
        }
    }
}
