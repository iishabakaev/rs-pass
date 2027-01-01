package dev.rs_pass.autofill

import android.content.ContentResolver
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns

/** Rejects asset subsections instead of exposing bytes outside the selected document. */
internal fun openPickedImport(resolver: ContentResolver, uri: Uri): ParcelFileDescriptor {
    require(uri.scheme == "content")
    return resolver.openFileDescriptor(uri, "r") ?: throw java.io.IOException("document unavailable")
}

/** A provider's display name is a label, never a filesystem path or document URI. */
internal fun pickedImportName(resolver: ContentResolver, uri: Uri): String {
    require(uri.scheme == "content")
    val name = try {
        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            val column = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (column >= 0 && cursor.moveToFirst()) cursor.getString(column) else null
        }
    } catch (_: Exception) {
        null
    }
    return name
        ?.substringAfterLast('/')
        ?.substringAfterLast('\\')
        ?.filterNot { it.isISOControl() }
        ?.take(255)
        ?.takeIf { it.isNotBlank() && it != "." && it != ".." }
        ?: "import"
}
