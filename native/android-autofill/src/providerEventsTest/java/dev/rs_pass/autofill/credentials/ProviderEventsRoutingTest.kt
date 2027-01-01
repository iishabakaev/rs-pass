package dev.rs_pass.autofill.credentials

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.os.CancellationSignal
import android.os.IBinder
import androidx.core.os.OutcomeReceiverCompat
import androidx.credentials.CreateCredentialResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialNoCreateOptionException
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.ProviderCreateCredentialRequest
import androidx.credentials.providerevents.CredentialEventsProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import dev.rs_pass.autofill.unlock.UnlockRequest
import dev.rs_pass.ffi.NoHandle
import dev.rs_pass.ffi.Target
import dev.rs_pass.ffi.UnlockedAccount
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

@RunWith(AndroidJUnit4::class)
@SdkSuppress(minSdkVersion = 34)
class ProviderEventsRoutingTest {
    @Test
    fun fillWithoutCallerClosesPreviousUpgradeAccount() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val target = Target.App(context.packageName)
        var closed = false
        val previous = object : UnlockedAccount(NoHandle) {
            override fun close() { closed = true }
        }
        try {
            assertTrue(ProviderEventsDev.replace {
                ProviderEventsDev.Fill(previous, "vault", "first", target, context.packageName, setOf("test"), Long.MAX_VALUE)
            })
            val next = UnlockRequest(UnlockRequest.Mode.Credential, target, "vault", "second")
            UnlockedAccount(NoHandle).use {
                assertFalse(ProviderEventsDev.retain(context, Intent(), next, it))
            }
            assertTrue(closed)
        } finally {
            ProviderEventsDev.clear()
        }
    }

    @Test
    fun aRefusedOrThrowingReplacementLeavesNoAccountToCloseTwice() {
        class Tracked : UnlockedAccount(NoHandle) {
            var closes = 0
            override fun close() { closes++ }
        }
        for (throws in listOf(false, true)) {
            val previous = Tracked()
            val rejected = Tracked()
            try {
                assertTrue(ProviderEventsDev.replace {
                    ProviderEventsDev.Fill(previous, "v", "i", Target.App("app"), "app", setOf("test"), Long.MAX_VALUE)
                })
                val result = runCatching {
                    ProviderEventsDev.replace { if (throws) error("unavailable") else null }
                }
                if (!result.getOrDefault(false)) rejected.close()
                assertEquals(throws, result.isFailure)
                assertFalse(result.getOrDefault(false))
            } finally {
                ProviderEventsDev.clear()
            }
            assertEquals(1, previous.closes)
            assertEquals(1, rejected.closes)
        }
    }

    @Test
    fun onlyTheOfficialPlayServicesBinderIsExposed() {
        assertNull(bind("rejected", "java.lang.Object"))
        assertNotNull(bind("accepted", "androidx.credentials.providerevents.playservices.CredentialEventsProviderPlayServices"))
    }

    @Test
    fun eventsEndpointRejectsInteractiveCreateRequests() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val signing = checkNotNull(
            context.packageManager.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo,
        )
        val request = ProviderCreateCredentialRequest(
            CreatePublicKeyCredentialRequest("""{"user":{"name":"test"}}"""),
            CallingAppInfo(context.packageName, signing, null),
        )
        val service = PasskeyEventsService()
        val finished = CountDownLatch(1)
        var result: CreateCredentialException? = null
        try {
            service.onCreateCredentialRequest(request, CancellationSignal(), object :
                OutcomeReceiverCompat<CreateCredentialResponse, CreateCredentialException> {
                override fun onResult(outcome: CreateCredentialResponse) = finished.countDown()
                override fun onError(error: CreateCredentialException) {
                    result = error
                    finished.countDown()
                }
            })
            assertTrue(finished.await(10, TimeUnit.SECONDS))
            assertTrue(result is CreateCredentialNoCreateOptionException)
        } finally {
            service.onDestroy()
        }
    }

    @Test
    fun exportedExchangeActivityRejectsADirectLaunch() {
        ActivityScenario.launchActivityForResult(ExchangeExportActivity::class.java).use { scenario ->
            assertEquals(Activity.RESULT_CANCELED, scenario.result.resultCode)
            assertNull(scenario.result.resultData)
        }
    }

    private fun bind(action: String, adapter: String): IBinder? {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val finished = CountDownLatch(1)
        var bound: IBinder? = null
        val connection = object : ServiceConnection {
            override fun onServiceConnected(component: ComponentName, binder: IBinder) {
                bound = binder
                finished.countDown()
            }

            override fun onNullBinding(component: ComponentName) = finished.countDown()
            override fun onServiceDisconnected(component: ComponentName) {}
        }
        val intent = Intent(context, PasskeyEventsService::class.java).setAction(action)
            .putExtra(CredentialEventsProvider.EVENTS_SERVICE_PROVIDER_KEY, adapter)
        assertTrue(context.bindService(intent, connection, Context.BIND_AUTO_CREATE))
        try {
            assertTrue(finished.await(10, TimeUnit.SECONDS))
            return bound
        } finally {
            context.unbindService(connection)
        }
    }
}
