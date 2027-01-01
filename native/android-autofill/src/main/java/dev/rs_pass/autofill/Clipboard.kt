package dev.rs_pass.autofill

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle

/** Sensitive clip, cleared after the delay if it is still ours (label + timestamp). */
internal class Clipboard(context: Context) {
    private val manager = context.getSystemService(ClipboardManager::class.java)
    private val handler = Handler(Looper.getMainLooper())
    private var ownTimestamp = 0L

    fun copy(text: String, clearAfterMs: Long) {
        val clip = ClipData.newPlainText(LABEL, text)
        val extras = PersistableBundle()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        } else {
            extras.putBoolean("android.content.extra.IS_SENSITIVE", true)
        }
        clip.description.extras = extras
        manager.setPrimaryClip(clip)
        ownTimestamp = manager.primaryClipDescription?.timestamp ?: 0L
        handler.removeCallbacksAndMessages(null)
        if (clearAfterMs > 0) handler.postDelayed({ clearOwn() }, clearAfterMs)
    }

    fun clearOwn() {
        val description = manager.primaryClipDescription ?: return
        if (description.label != LABEL || description.timestamp != ownTimestamp) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            manager.clearPrimaryClip()
        } else {
            // API 26-27 have no clearPrimaryClip: overwrite the secret with an empty clip.
            manager.setPrimaryClip(ClipData.newPlainText("", ""))
        }
    }

    private companion object {
        const val LABEL = "rs-pass"
    }
}
