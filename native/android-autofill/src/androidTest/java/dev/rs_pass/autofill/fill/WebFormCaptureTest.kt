package dev.rs_pass.autofill.fill

import android.Manifest
import android.accessibilityservice.AccessibilityServiceInfo
import android.app.Activity
import android.content.ComponentName
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.SystemClock
import android.provider.Settings
import android.service.autofill.AutofillService
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.MotionEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.view.autofill.AutofillManager
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.test.filters.SdkSuppress
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.rs_pass.ffi.Target
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.lang.ref.WeakReference
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/** Exercise Chromium's OS field tree without a vault, network request or browser installation. */
@RunWith(AndroidJUnit4::class)
class WebFormCaptureTest {
    @Test
    @SdkSuppress(minSdkVersion = Build.VERSION_CODES.Q)
    fun frameworkBindsConsecutiveWebViewScreensToTheOriginalForm() {
        assumeTrue(Build.HARDWARE in setOf("ranchu", "goldfish"))
        assumeTrue(InstrumentationRegistry.getArguments().getString("webForms") == "true")
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val settings = context.contentResolver
        val old = Settings.Secure.getString(settings, "autofill_service")
        val service = ComponentName(context, WebFormProbe::class.java).flattenToString()
        fun select(value: String?) {
            val automation = instrumentation.uiAutomation
            automation.adoptShellPermissionIdentity(Manifest.permission.WRITE_SECURE_SETTINGS)
            try {
                check(Settings.Secure.putString(settings, "autofill_service", value))
            } finally {
                automation.dropShellPermissionIdentity()
            }
        }
        try {
            select(service)
            val manager = context.getSystemService(AutofillManager::class.java)
            val end = SystemClock.elapsedRealtime() + 5_000
            while (manager.autofillServiceComponentName?.flattenToString() != service && SystemClock.elapsedRealtime() < end) {
                SystemClock.sleep(40)
            }
            assertEquals(service, manager.autofillServiceComponentName?.flattenToString())
            WebFormProbe.forms.clear()
            WebFormActivity.ready.clear()
            for (sameSite in listOf(false, true)) {
                val start = Intent(context, WebFormActivity::class.java)
                ActivityScenario.launch<WebFormActivity>(start).use { first ->
                    tapField()
                    assertEquals("username", WebFormProbe.forms.poll(15, TimeUnit.SECONDS))
                    instrumentation.sendStringSync("probeuser")
                    waitForInput("probeuser")
                    first.onActivity { it.next(sameSite) }
                    tapField()
                    assertEquals(if (sameSite) "paired" else "unpaired", WebFormProbe.forms.poll(15, TimeUnit.SECONDS))
                    if (sameSite) {
                        instrumentation.sendStringSync("probepass")
                        waitForInput("probepass")
                        instrumentation.runOnMainSync { checkNotNull(WebFormActivity.current.get()).submit() }
                        acceptSave()
                        assertEquals("saved", WebFormProbe.forms.poll(15, TimeUnit.SECONDS))
                    } else {
                        instrumentation.runOnMainSync { WebFormActivity.current.get()?.finish() }
                    }
                }
            }
        } finally {
            instrumentation.runOnMainSync { WebFormActivity.current.get()?.finish() }
            select(old)
        }
    }

    private fun waitForInput(expected: String) {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val end = SystemClock.elapsedRealtime() + 5_000
        val received = LinkedBlockingQueue<Boolean>()
        while (SystemClock.elapsedRealtime() < end) {
            instrumentation.runOnMainSync { checkNotNull(WebFormActivity.current.get()).inputReady(expected, received::offer) }
            if (received.poll(300, TimeUnit.MILLISECONDS) == true) return
        }
        error("WebView did not receive the complete fixture input")
    }

    private fun acceptSave() {
        val automation = InstrumentationRegistry.getInstrumentation().uiAutomation
        val info = automation.serviceInfo
        info.flags = info.flags or AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
        automation.serviceInfo = info
        val end = SystemClock.elapsedRealtime() + 10_000
        while (SystemClock.elapsedRealtime() < end) {
            val accept = automation.rootInActiveWindow?.findAccessibilityNodeInfosByViewId("android:id/autofill_save_yes")
                ?.singleOrNull()
            if (accept?.performAction(AccessibilityNodeInfo.ACTION_CLICK) == true) return
            SystemClock.sleep(80)
        }
        error("Android did not offer to save the web login")
    }

    private fun tapField() {
        val point = checkNotNull(WebFormActivity.ready.poll(12, TimeUnit.SECONDS)) { "web input did not render" }
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val time = SystemClock.uptimeMillis()
        for (action in listOf(MotionEvent.ACTION_DOWN, MotionEvent.ACTION_UP)) {
            val event = MotionEvent.obtain(time, SystemClock.uptimeMillis(), action, point.first, point.second, 0)
            event.source = android.view.InputDevice.SOURCE_TOUCHSCREEN
            try { instrumentation.sendPointerSync(event) } finally { event.recycle() }
        }
    }
}

/** Test APK only. Inspect form shape exclusively for this test's own activity. */
class WebFormProbe : AutofillService() {
    override fun onFillRequest(request: FillRequest, signal: CancellationSignal, callback: FillCallback) {
        val step = request.fillContexts.last()
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q ||
            step.structure.activityComponent != ComponentName(this, WebFormActivity::class.java)) return callback.onSuccess(null)
        val fill = FillTarget.parse(step.structure, step.focusedId)
        val plan = fill?.let { DelayedLogin.forFill(request, it) }
        val shape = when {
            fill?.target !in sites || fill?.packageName != packageName -> "unbound"
            plan?.paired == true -> "paired"
            plan != null && fill.usernameStep != null -> "username"
            plan == null && fill.passwordStep != null -> "unpaired"
            else -> "other"
        }
        callback.onSuccess(fill?.let { FillDatasets.locked(this, it, emptyList(), plan) })
        forms.offer(shape)
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val fixture = ComponentName(this, WebFormActivity::class.java)
        if (request.fillContexts.last().structure.activityComponent == fixture) {
            val pair = DelayedLogin.submitted(request) {
                it.packageName == packageName && it.target == Target.Web("https://login.example.test")
            }
            val typed = pair?.second
            val matched = typed?.needsConfirmation == true && typed.username == "probeuser" && typed.password == "probepass"
            forms.offer(if (matched) "saved" else "discarded")
        }
        callback.onSuccess()
    }

    companion object {
        val forms = LinkedBlockingQueue<String>()
        private val sites = setOf(Target.Web("https://login.example.test"), Target.Web("https://other.example.test"))
    }
}

class WebFormActivity : Activity() {
    private lateinit var page: WebView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val password = intent.getBooleanExtra("password", false)
        current = WeakReference(this)
        page = WebView(this)
        setContentView(page)
        // Only the local fixture document is served. Wait for renderer input to catch up before committing.
        page.settings.javaScriptEnabled = true
        val kind = if (password) "name=pass type=password autocomplete=current-password" else "name=user type=text autocomplete=username"
        val body = "<meta name=viewport content='width=device-width,initial-scale=1'><form><input $kind " +
            "style='position:fixed;inset:20%;width:60%;height:60%'></form>"
        page.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(view: WebView, request: android.webkit.WebResourceRequest) =
                android.webkit.WebResourceResponse("text/html", "utf-8",
                    (if (request.isForMainFrame) body else "").byteInputStream())

            override fun onPageFinished(view: WebView, url: String) {
                view.postVisualStateCallback(0, object : WebView.VisualStateCallback() {
                    override fun onComplete(requestId: Long) {
                        val at = IntArray(2)
                        view.getLocationOnScreen(at)
                        ready.offer((at[0] + view.width / 2f) to (at[1] + view.height / 2f))
                    }
                })
            }
        }
        page.loadUrl(if (intent.getBooleanExtra("otherSite", false)) "https://other.example.test/" else "https://login.example.test/")
    }

    fun inputReady(expected: String, ready: (Boolean) -> Unit) {
        val quoted = org.json.JSONObject.quote(expected)
        page.evaluateJavascript("document.querySelector('input').value === $quoted") { result -> ready(result == "true") }
    }

    fun next(sameSite: Boolean) {
        getSystemService(AutofillManager::class.java).commit()
        startActivity(Intent(this, WebFormActivity::class.java).putExtra("password", true).putExtra("otherSite", !sameSite))
    }

    fun submit() {
        getSystemService(AutofillManager::class.java).commit()
        finish()
    }

    override fun onDestroy() {
        if (current.get() === this) current.clear()
        page.destroy()
        super.onDestroy()
    }

    companion object {
        val ready = LinkedBlockingQueue<Pair<Float, Float>>()
        var current = WeakReference<WebFormActivity>(null)
    }
}
