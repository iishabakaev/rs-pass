package dev.rs_pass.autofill.credentials

import android.Manifest
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.lifecycle.lifecycleScope
import androidx.credentials.providerevents.ProviderEventsManager
import androidx.credentials.providerevents.exception.ImportCredentialsCancellationException
import androidx.credentials.providerevents.exception.ImportCredentialsNoExportOptionException
import androidx.credentials.providerevents.transfer.ImportCredentialsRequest
import dev.rs_pass.autofill.ProviderDiagnostics
import dev.rs_pass.autofill.ProviderStep
import dev.rs_pass.autofill.R
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex

class ExchangeSettingsActivity : ExchangeActivity() {
    private val notifications = registerForActivityResult(ActivityResultContracts.RequestPermission()) {}
    private var pending: ByteArray? = null
    private lateinit var choices: LinearLayout

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        choices = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        button(R.string.events_receive) { run(::receive) }
        button(R.string.events_offer) { run(::offer) }
        if (Build.VERSION.SDK_INT >= 33) {
            button(R.string.events_notifications) { notifications.launch(Manifest.permission.POST_NOTIFICATIONS) }
        }
        setContentView(choices)
    }

    private fun button(label: Int, click: () -> Unit) {
        choices.addView(Button(this).apply {
            setText(label)
            setOnClickListener { click() }
        })
    }

    private fun run(action: suspend () -> Unit) {
        setButtonsEnabled(false)
        lifecycleScope.launch {
            try {
                action()
            } catch (error: CancellationException) {
                throw error
            } catch (_: ImportCredentialsCancellationException) {
                // The user dismissed the selector.
            } catch (_: ImportCredentialsNoExportOptionException) {
                Toast.makeText(this@ExchangeSettingsActivity, R.string.events_no_passkeys, Toast.LENGTH_SHORT).show()
            } catch (error: Exception) {
                val activity = this@ExchangeSettingsActivity
                if (!ProviderDiagnostics.cancelled(error)) {
                    val code = ProviderDiagnostics.record(activity, ProviderStep.CREDENTIALS, error)
                    val message = listOfNotNull(getString(R.string.events_failed), code).joinToString("\n")
                    Toast.makeText(activity, message, Toast.LENGTH_LONG).show()
                }
            } finally {
                setButtonsEnabled(true)
            }
        }
    }

    private fun setButtonsEnabled(enabled: Boolean) {
        for (i in 0 until choices.childCount) choices.getChildAt(i).isEnabled = enabled
    }

    private suspend fun offer() {
        ExchangeOffer.register(this)
        Toast.makeText(this, R.string.events_offered, Toast.LENGTH_LONG).show()
    }

    private suspend fun receive() {
        // The beta01 adapter uses one private cache path for transfers.
        if (!receiving.tryLock()) return
        val response = try {
            val request = ImportCredentialsRequest(setOf(PUBLIC_KEY_CREDENTIAL), emptySet())
            ProviderEventsManager.create(this).importCredentials(this, request)
        } finally {
            receiving.unlock()
        }
        val source = response.callingAppInfo.packageName
        if (source == packageName || !deviceUnlocked(this)) return
        val cxf = response.response.responseJson
        require(cxf.length <= 64 * 1024 * 1024)
        discard()
        pending = cxf.toByteArray(Charsets.UTF_8)
        AlertDialog.Builder(this)
            .setMessage(getString(R.string.events_receive_from, source))
            .setPositiveButton(R.string.events_receive) { _, _ -> importPending() }
            .setNegativeButton(android.R.string.cancel) { _, _ -> discard() }
            .setOnCancelListener { discard() }
            .show()
    }

    private fun importPending() {
        val payload = pending ?: return
        unlock(R.string.events_receive, { account, vault ->
            account.retainVault(vault)
            account.importPasskeyExchange(vault, payload)
            account.refreshPasskeyIndex(this)
        }) {
            discard()
            Toast.makeText(this, R.string.events_received, Toast.LENGTH_SHORT).show()
            finish()
        }
    }

    private fun discard() {
        pending?.fill(0)
        pending = null
    }

    override fun onStop() {
        super.onStop()
        if (pending != null) {
            discard()
            finish()
        }
    }

    override fun onDestroy() {
        discard()
        super.onDestroy()
    }

    private companion object {
        val receiving = Mutex()
    }
}
