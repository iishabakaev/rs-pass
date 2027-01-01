package dev.rs_pass.autofill.credentials

import android.os.Bundle
import android.view.WindowManager
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import dev.rs_pass.autofill.AccountFiles
import dev.rs_pass.autofill.ProviderDiagnostics
import dev.rs_pass.autofill.ProviderStep
import dev.rs_pass.autofill.R
import dev.rs_pass.autofill.unlock.UnlockView
import dev.rs_pass.ffi.FfiException
import dev.rs_pass.ffi.UnlockedAccount
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

abstract class ExchangeActivity : FragmentActivity() {
    @Volatile private var foreground = false

    override fun onCreate(savedInstanceState: Bundle?) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
    }

    override fun onStart() {
        super.onStart()
        foreground = true
    }

    override fun onStop() {
        foreground = false
        super.onStop()
    }

    protected fun unlock(
        title: Int,
        action: (UnlockedAccount, String) -> Unit,
        complete: () -> Unit,
    ) {
        val view = UnlockView(this, title)
        setContentView(view)
        view.unlock.setOnClickListener {
            if (view.password.text.isEmpty()) return@setOnClickListener
            val password = view.password.text.toString()
            view.password.text.clear()
            view.busy(true)
            lifecycleScope.launch {
                try {
                    withContext(Dispatchers.IO) {
                        val files = AccountFiles(this@ExchangeActivity)
                        val vault = checkNotNull(files.personalVaultId())
                        val account = ProviderDiagnostics.capture(this@ExchangeActivity, ProviderStep.PASSWORD_UNLOCK) {
                            UnlockedAccount.withPassword(files.dataDir, files.keyDir, password)
                        }
                        account.use {
                            ensureActive()
                            check(foreground && deviceUnlocked(this@ExchangeActivity))
                            action(it, vault)
                        }
                    }
                    complete()
                } catch (error: CancellationException) {
                    throw error
                } catch (_: FfiException.NoMatch) {
                    view.showError(R.string.events_no_passkeys)
                } catch (error: Exception) {
                    if (!ProviderDiagnostics.cancelled(error)) {
                        val code = ProviderDiagnostics.record(this@ExchangeActivity, ProviderStep.CREDENTIALS, error)
                        view.showError(R.string.events_failed, code)
                    }
                } finally {
                    view.busy(false)
                }
            }
        }
    }
}
