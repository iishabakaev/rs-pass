package dev.rs_pass.autofill

import android.app.Activity
import android.content.ClipData
import android.content.Intent
import androidx.core.content.FileProvider
import java.io.File
import java.io.IOException
import java.util.UUID
import java.util.concurrent.TimeUnit

class DiagnosticFileProvider : FileProvider()

/** Shares a reviewed report through a read-only grant to a private cache file. */
internal class DiagnosticReport(private val activity: Activity) {
    fun share(data: ByteArray, archive: Boolean) {
        if (activity.isFinishing || activity.isDestroyed) throw IOException("share unavailable")
        val root = File(activity.cacheDir, "diagnostics-share")
        if (!root.isDirectory && !root.mkdirs()) throw IOException("share unavailable")
        cleanStale(root)
        val directory = File(root, UUID.randomUUID().toString())
        if (!directory.mkdir()) throw IOException("share unavailable")
        try {
            val name = if (archive) "rs-pass-diagnostics.zip" else "rs-pass-diagnostic-report.txt"
            val file = File(directory, name)
            file.writeBytes(data)
            val uri = FileProvider.getUriForFile(activity, "${activity.packageName}.diagnostics", file)
            val send = Intent(Intent.ACTION_SEND).apply {
                type = if (archive) "application/zip" else "text/plain"
                putExtra(Intent.EXTRA_STREAM, uri)
                clipData = ClipData.newRawUri(name, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            activity.startActivity(Intent.createChooser(send, null))
        } catch (error: Exception) {
            directory.deleteRecursively()
            throw error
        }
    }

    private fun cleanStale(root: File) {
        // A chooser callback reports target selection, not when the recipient has read the file.
        // Keep recent files available, including when another report is shared immediately.
        val cutoff = System.currentTimeMillis() - TimeUnit.DAYS.toMillis(1)
        root.listFiles()?.filter { it.lastModified() < cutoff }?.forEach { it.deleteRecursively() }
    }
}
