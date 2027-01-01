package dev.rs_pass.autofill

import android.content.ContentProvider
import android.content.ContentValues
import android.content.res.AssetFileDescriptor
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class PickedImportTest {
    @Test
    fun opaqueDocumentUsesOnlySafeDisplayNameAndNeverLeaksUri() {
        val resolver = InstrumentationRegistry.getInstrumentation().context.contentResolver
        for ((document, expected) in mapOf(
            "export" to "passwords.csv",
            "key" to "vault.keyx",
            "unsafe" to "export.csv",
            "missing" to "import",
            "denied" to "import",
        )) {
            val uri = Uri.parse("content://dev.rs_pass.autofill.test.import/$document")
            assertEquals(expected, pickedImportName(resolver, uri))
        }
    }

    @Test
    fun selectedDocumentOpensReadOnlyAndAssetSubsectionsAreRefused() {
        val resolver = InstrumentationRegistry.getInstrumentation().context.contentResolver
        val uri = Uri.parse("content://dev.rs_pass.autofill.test.import/export")
        ParcelFileDescriptor.AutoCloseInputStream(openPickedImport(resolver, uri)).use {
            assertEquals("name,url,username,password\n", it.bufferedReader().readText())
        }
        assertThrows(java.io.FileNotFoundException::class.java) {
            openPickedImport(resolver, uri.buildUpon().appendPath("slice").build()).close()
        }
        assertThrows(IllegalArgumentException::class.java) {
            openPickedImport(resolver, Uri.parse("file:///private/export.csv")).close()
        }
    }
}

/** Test-only metadata provider; contains no account data and requests no storage permissions. */
class ImportDocumentProvider : ContentProvider() {
    override fun onCreate() = true

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor {
        if (uri.lastPathSegment == "denied") throw SecurityException("unavailable")
        val name = when (uri.lastPathSegment) {
            "export" -> "passwords.csv"
            "key" -> "vault.keyx"
            "unsafe" -> "../../private\\export\n.csv"
            else -> null
        }
        return MatrixCursor(arrayOf(OpenableColumns.DISPLAY_NAME)).apply { addRow(arrayOf(name)) }
    }

    override fun getType(uri: Uri) = "application/octet-stream"

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor {
        check(mode == "r")
        val file = java.io.File.createTempFile("import-fixture-", ".csv", context!!.cacheDir)
        try {
            file.writeText("name,url,username,password\n")
            return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
        } finally {
            check(file.delete())
        }
    }

    override fun openAssetFile(uri: Uri, mode: String): AssetFileDescriptor =
        AssetFileDescriptor(
            openFile(uri, mode),
            if (uri.lastPathSegment == "slice") 5 else 0,
            if (uri.lastPathSegment == "slice") 3 else AssetFileDescriptor.UNKNOWN_LENGTH,
        )

    override fun insert(uri: Uri, values: ContentValues?): Uri? = throw UnsupportedOperationException()
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?) =
        throw UnsupportedOperationException()
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?) =
        throw UnsupportedOperationException()
}
