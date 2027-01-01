package dev.rs_pass.autofill

import android.app.Activity
import android.app.Dialog
import android.content.pm.PackageManager
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageProxy
import androidx.camera.view.CameraController
import androidx.camera.view.LifecycleCameraController
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import com.google.zxing.BinaryBitmap
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/** One camera request at a time. Request and camera lifecycle run on the UI thread. */
internal class PairingScanner(private val activity: Activity) {
    private val ui = Handler(Looper.getMainLooper())
    private var request: Request? = null
    private var cancelledId: Long? = null

    private class Request(val args: PairingScanArgs, val invoke: Invoke) {
        var dialog: Dialog? = null
        var camera: LifecycleCameraController? = null
        var preview: PreviewView? = null
        val executor = Executors.newSingleThreadExecutor()
        val finished = AtomicBoolean(false)
    }

    fun begin(args: PairingScanArgs, invoke: Invoke): Boolean {
        if (cancelledId == args.scanId) {
            cancelledId = null
            invoke.resolve(JSObject())
            return false
        }
        if (request != null || activity.isFinishing || activity.isDestroyed ||
            !activity.packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)
        ) {
            invoke.reject("pairing camera unavailable")
            return false
        }
        val current = Request(args, invoke)
        request = current
        ui.postAtTime({ finish(current) }, current, SystemClock.uptimeMillis() + 60_000)
        return true
    }

    fun open(invoke: Invoke, authorized: Boolean) {
        val current = request?.takeIf { it.invoke === invoke } ?: return
        val owner = activity as? FragmentActivity
        if (!authorized || owner == null ||
            !owner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
        ) {
            finish(current, unavailable = true)
            return
        }
        try {
            val preview = PreviewView(activity).apply {
                implementationMode = PreviewView.ImplementationMode.COMPATIBLE
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
            }
            current.preview = preview
            current.dialog = dialog(current, preview)
            val camera = LifecycleCameraController(activity)
            current.camera = camera
            camera.setEnabledUseCases(CameraController.IMAGE_ANALYSIS)
            camera.setImageAnalysisAnalyzer(current.executor) { image ->
                analyze(current, image)
            }
            val initialized = camera.initializationFuture
            initialized.addListener({
                if (request === current) {
                    try {
                        initialized.get()
                        camera.cameraSelector = if (camera.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA)) {
                            CameraSelector.DEFAULT_BACK_CAMERA
                        } else {
                            CameraSelector.DEFAULT_FRONT_CAMERA
                        }
                        camera.bindToLifecycle(owner)
                        preview.controller = camera
                    } catch (_: Exception) {
                        finish(current, unavailable = true)
                    }
                }
            }, ContextCompat.getMainExecutor(activity))
        } catch (_: Exception) {
            finish(current, unavailable = true)
        }
    }

    fun cancel(scanId: Long? = null) {
        val current = request
        if (current != null && (scanId == null || scanId == current.args.scanId)) {
            finish(current)
        } else if (scanId != null) {
            // Closing the form may reach the plugin before its pending scan command.
            cancelledId = scanId
        }
    }

    fun pause() {
        request?.takeIf { it.dialog != null }?.let { finish(it) }
    }

    private fun dialog(current: Request, preview: PreviewView): Dialog {
        val title = TextView(activity).apply {
            text = current.args.title
            textSize = 18f
            gravity = android.view.Gravity.CENTER
            ViewCompat.setAccessibilityHeading(this, true)
        }
        val cancel = Button(activity).apply {
            text = current.args.cancel
            setOnClickListener { finish(current) }
        }
        val content = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            addView(title)
            addView(preview, LinearLayout.LayoutParams(-1, 0, 1f))
            addView(cancel, LinearLayout.LayoutParams(-1, -2))
        }
        ViewCompat.setOnApplyWindowInsetsListener(content) { view, insets ->
            val safe = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout(),
            )
            view.setPadding(safe.left, safe.top, safe.right, safe.bottom)
            insets
        }
        return Dialog(activity, android.R.style.Theme_Material_NoActionBar).apply {
            window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            setContentView(content)
            setOnDismissListener { finish(current) }
            show()
            window?.setLayout(-1, -1)
        }
    }

    private fun analyze(current: Request, image: ImageProxy) {
        image.use {
            if (current.finished.get()) return
            val text = decodePairingQr(image) ?: return
            if (current.finished.compareAndSet(false, true)) {
                ui.post { finish(current, text = text) }
            }
        }
    }

    private fun finish(current: Request, text: String? = null, unavailable: Boolean = false) {
        if (request !== current) return
        request = null
        current.finished.set(true)
        ui.removeCallbacksAndMessages(current)
        current.camera?.clearImageAnalysisAnalyzer()
        current.preview?.controller = null
        current.camera?.unbind()
        current.executor.shutdown()
        current.dialog?.dismiss()
        if (unavailable) {
            current.invoke.reject("pairing camera unavailable")
        } else {
            current.invoke.resolve(JSObject().apply {
                if (text != null) put("text", text)
            })
        }
    }
}

private fun decodePairingQr(image: ImageProxy): String? {
    val width = image.width
    val height = image.height
    if (width !in 1..2048 || height !in 1..2048) return null
    val plane = image.planes.firstOrNull() ?: return null
    if (plane.pixelStride != 1 || plane.rowStride < width) return null
    val buffer = plane.buffer.duplicate()
    val start = buffer.position()
    if (plane.rowStride.toLong() * (height - 1) + width > buffer.remaining()) return null
    val luminance = ByteArray(width * height)
    try {
        repeat(height) { row ->
            buffer.position(start + row * plane.rowStride)
            buffer.get(luminance, row * width, width)
        }
        val source = PlanarYUVLuminanceSource(luminance, width, height, 0, 0, width, height, false)
        val text = QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source))).text
        return text.takeIf { it.length <= 4096 } ?: ""
    } catch (_: ReaderException) {
        return null
    } finally {
        luminance.fill(0)
    }
}
