package dev.rs_pass.autofill

import android.database.MatrixCursor
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract.Document
import android.provider.DocumentsProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.util.UUID
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class SyncDocumentTreeTest {
    @Test
    fun compactedLogRetainsConcurrentAppendAndKeepsFailedReplacementReadable() {
        val resolver = InstrumentationRegistry.getInstrumentation().context.contentResolver
        val root = "content://dev.rs_pass.autofill.test.sync/tree/root%3Aopaque"
        val path = "$root/reclaim-vault/devices"
        val name = "${UUID.randomUUID()}.log"
        val devices = SyncDocumentTree(resolver, path)
        devices.run("mkdir", null)
        val log = SyncDocumentTree(resolver, "$path/$name")
        fun write(operation: String, bytes: String, append: Boolean = false): String? {
            val reply = log.run(operation, null)
            val file = ParcelFileDescriptor.adoptFd(reply.getInt("fd"))
            ParcelFileDescriptor.AutoCloseOutputStream(file).use {
                if (append) it.channel.position(it.channel.size())
                it.write(bytes.toByteArray())
                it.fd.sync()
            }
            return if (reply.has("token")) reply.getString("token") else null
        }
        fun reopen(): String {
            val file = ParcelFileDescriptor.adoptFd(log.run("read", null).getInt("fd"))
            return ParcelFileDescriptor.AutoCloseInputStream(file).bufferedReader().use { it.readText() }
        }

        write("log", "original")
        val stale = write("stageLog", "stale compacted suffix")
        write("log", " append", append = true)
        assertThrows(IOException::class.java) { log.run("publishLog", stale) }
        assertEquals("original append", reopen())

        val replacement = write("stageLog", "compacted suffix including append")
        SyncFixtureProvider.failLogRename = true
        try {
            assertThrows(IOException::class.java) { log.run("publishLog", replacement) }
            assertEquals("original append", reopen())
            val names = devices.run("files", null).getJSONArray("names")
            assertEquals(true, (0 until names.length()).any { names.getString(it) == name })
        } finally {
            SyncFixtureProvider.failLogRename = false
        }
        log.run("publishLog", replacement)
        assertEquals("compacted suffix including append", reopen())
    }

    @Test
    fun independentStagesPublishOnlyTheirOwnBytesAndRecoverAfterProviderFailure() {
        val resolver = InstrumentationRegistry.getInstrumentation().context.contentResolver
        val root = "content://dev.rs_pass.autofill.test.sync/tree/root%3Aopaque"
        val path = "$root/test-vault"
        SyncDocumentTree(resolver, "$path/devices").run("mkdir", null)
        val a = SyncDocumentTree(resolver, path)
        val b = SyncDocumentTree(resolver, path)
        fun stage(tree: SyncDocumentTree, bytes: String): String {
            val reply = tree.run("stage", null)
            val file = ParcelFileDescriptor.adoptFd(reply.getInt("fd"))
            ParcelFileDescriptor.AutoCloseOutputStream(file).use {
                it.write(bytes.toByteArray())
                it.fd.sync()
            }
            return reply.getString("token")
        }
        fun reopen(): String {
            val reply = SyncDocumentTree(resolver, "$path/vault.join").run("read", null)
            val file = ParcelFileDescriptor.adoptFd(reply.getInt("fd"))
            return ParcelFileDescriptor.AutoCloseInputStream(file).bufferedReader().use { it.readText() }
        }

        a.run("publish", stage(a, "previous"))
        val first = stage(a, "new signed join")
        val second = stage(b, "incomplete")
        a.run("publish", first)
        assertEquals("new signed join", reopen())
        assertThrows(IOException::class.java) { b.run("publish", second) }
        assertEquals("new signed join", reopen())

        val retry = stage(a, "replacement")
        SyncFixtureProvider.failCanonicalRename = true
        try {
            assertThrows(IOException::class.java) { a.run("publish", retry) }
            assertEquals("new signed join", reopen())
        } finally {
            SyncFixtureProvider.failCanonicalRename = false
        }
        a.run("publish", retry)
        assertEquals("replacement", reopen())
    }
}

class SyncFixtureProvider : DocumentsProvider() {
    companion object {
        @Volatile var failCanonicalRename = false
        @Volatile var failLogRename = false
        private const val ROOT = "root:opaque"
    }

    private data class Entry(val parent: String, var name: String, val mime: String, val file: File)
    private val entries = linkedMapOf<String, Entry>()

    override fun onCreate() = true
    override fun queryRoots(projection: Array<out String>?) = MatrixCursor(emptyArray<String>())

    override fun isChildDocument(parentDocumentId: String, documentId: String): Boolean {
        var current = documentId
        while (current != ROOT) {
            if (current == parentDocumentId) return true
            current = entries[current]?.parent ?: return false
        }
        return parentDocumentId == ROOT
    }

    override fun queryDocument(documentId: String, projection: Array<out String>?): MatrixCursor {
        val entry = if (documentId == ROOT) null else entry(documentId)
        return MatrixCursor(columns(projection)).apply { row(documentId, entry) }
    }

    override fun queryChildDocuments(
        parentDocumentId: String,
        projection: Array<out String>?,
        sortOrder: String?,
    ): MatrixCursor = MatrixCursor(columns(projection)).apply {
        entries.filter { it.value.parent == parentDocumentId }.forEach { (id, entry) -> row(id, entry) }
    }

    override fun createDocument(parentDocumentId: String, mimeType: String, displayName: String): String {
        val id = "opaque:" + UUID.randomUUID()
        val file = File.createTempFile("saf-sync", ".fixture", requireNotNull(context).cacheDir)
        entries[id] = Entry(parentDocumentId, displayName, mimeType, file)
        return id
    }

    override fun renameDocument(documentId: String, displayName: String): String {
        if (failCanonicalRename && displayName == "vault.join") throw FileNotFoundException()
        if (failLogRename && displayName.endsWith(".log")) throw FileNotFoundException()
        val entry = entry(documentId)
        if (entries.values.any { it.parent == entry.parent && it.name == displayName }) throw FileNotFoundException()
        entry.name = displayName
        return documentId
    }

    override fun deleteDocument(documentId: String) {
        entries.remove(documentId)?.file?.delete()
    }

    override fun openDocument(documentId: String, mode: String, signal: CancellationSignal?): ParcelFileDescriptor =
        ParcelFileDescriptor.open(entry(documentId).file, ParcelFileDescriptor.parseMode(mode))

    private fun entry(id: String) = entries[id] ?: throw FileNotFoundException()

    private fun columns(projection: Array<out String>?): Array<out String> =
        projection ?: arrayOf(Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME, Document.COLUMN_MIME_TYPE)

    private fun MatrixCursor.row(id: String, entry: Entry?) {
        addRow(columnNames.map { column ->
            when (column) {
                Document.COLUMN_DOCUMENT_ID -> id
                Document.COLUMN_DISPLAY_NAME -> entry?.name ?: "Fixture root"
                Document.COLUMN_MIME_TYPE -> entry?.mime ?: Document.MIME_TYPE_DIR
                else -> null
            }
        })
    }
}
