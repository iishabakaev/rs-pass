package dev.rs_pass.autofill.credentials

import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.os.Process
import android.os.SystemClock
import androidx.appcompat.app.AlertDialog
import androidx.lifecycle.lifecycleScope
import androidx.credentials.providerevents.IntentHandler
import androidx.credentials.providerevents.transfer.ImportCredentialsResponse
import androidx.credentials.providerevents.transfer.ProviderImportCredentialsRequest
import com.google.android.gms.common.GoogleSignatureVerifier
import dev.rs_pass.autofill.R
import kotlinx.coroutines.launch

class ExchangeExportActivity : ExchangeActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!trustedSelector()) return finish()
        val request = runCatching { IntentHandler.retrieveProviderImportCredentialsRequest(intent) }.getOrNull()
            ?: return finish()
        if (!permitsTransfer(request)) return finish()
        lifecycleScope.launch {
            val expires = ExchangeOffer.claim(this@ExchangeExportActivity, request.credId) ?: return@launch finish()
            confirm(request, expires)
        }
    }

    @Suppress("DEPRECATION")
    private fun trustedSelector(): Boolean {
        if (callingPackage != "com.google.android.gms") return false
        return runCatching {
            val selector = packageManager.getPackageInfo("com.google.android.gms", PackageManager.GET_SIGNATURES)
            GoogleSignatureVerifier.getInstance(this).isGooglePublicSignedPackage(selector)
        }.getOrDefault(false)
    }

    private fun permitsTransfer(request: ProviderImportCredentialsRequest): Boolean =
        request.callingAppInfo.packageName != packageName &&
            request.uri.scheme == "content" &&
            PUBLIC_KEY_CREDENTIAL in request.request.credentialTypes &&
            checkUriPermission(request.uri, Process.myPid(), Process.myUid(), Intent.FLAG_GRANT_WRITE_URI_PERMISSION) ==
            PackageManager.PERMISSION_GRANTED

    private fun confirm(request: ProviderImportCredentialsRequest, expires: Long) {
        AlertDialog.Builder(this)
            .setMessage(getString(R.string.events_send_to, request.callingAppInfo.packageName))
            .setPositiveButton(R.string.events_send) { _, _ -> export(request, expires) }
            .setNegativeButton(android.R.string.cancel) { _, _ -> finish() }
            .setOnCancelListener { finish() }
            .show()
    }

    private fun export(request: ProviderImportCredentialsRequest, expires: Long) {
        val result = Intent()
        unlock(R.string.events_send, { account, vault ->
            check(SystemClock.elapsedRealtime() < expires && permitsTransfer(request))
            val payload = account.exportPasskeyExchange(vault)
            try {
                val response = ImportCredentialsResponse(payload.toString(Charsets.UTF_8))
                IntentHandler.setImportCredentialsResponse(this, request.uri, result, response)
            } finally {
                payload.fill(0)
            }
        }) {
            setResult(RESULT_OK, result)
            finish()
        }
    }
}
