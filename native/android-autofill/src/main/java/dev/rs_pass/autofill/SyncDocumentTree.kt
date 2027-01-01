package dev.rs_pass.autofill

import android.content.ContentResolver
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import app.tauri.plugin.JSObject
import java.io.IOException
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.Executors
import org.json.JSONArray

internal class MissingSyncDocument : IOException()

internal class SyncDocumentTree(
    private val resolver: ContentResolver,
    path: String,
) {
    companion object {
        val worker = Executors.newSingleThreadExecutor()
        private val component = Regex("[a-zA-Z0-9._-]+")
    }

    private val pending = ".rspass-join-pending-"
    private val previous = ".rspass-join-previous-"
    private val join = "vault.join"
    private val uriParts = path.split('/', limit = 6)
    private val tree = Uri.parse(uriParts.take(5).joinToString("/"))
    private val components = uriParts.getOrNull(5)?.split('/').orEmpty()

    init {
        require(tree.scheme == ContentResolver.SCHEME_CONTENT && tree.authority != null)
        require(DocumentsContract.isTreeUri(tree) && tree.pathSegments.size == 2)
        require(tree.query == null && tree.fragment == null)
        require(components.all { it.matches(component) && it != "." && it != ".." })
    }

    private data class Entry(val uri: Uri, val name: String, val directory: Boolean)
    private data class Publication(val parent: Uri, val name: String, val pending: String, val previous: String)

    private fun joinPublication(parent: Uri = directory()) = Publication(parent, join, pending, previous)

    private fun logPublication(parent: Uri, name: String): Publication? {
        if (name == "vault.retained") {
            return Publication(parent, name, ".rspass-proof-pending-", ".rspass-proof-previous-")
        }
        if (!name.endsWith(".log")) return null
        val device = name.removeSuffix(".log")
        if (runCatching { UUID.fromString(device).toString() }.getOrNull() != device) return null
        return Publication(parent, name, ".rspass-log-pending-$device-", ".rspass-log-previous-$device-")
    }

    private fun logPublication(): Publication =
        logPublication(directory(components.dropLast(1)), components.last()) ?: throw IOException()

    private fun root() = DocumentsContract.buildDocumentUriUsingTree(
        tree, DocumentsContract.getTreeDocumentId(tree),
    )

    private fun children(parent: Uri): List<Entry> {
        val uri = DocumentsContract.buildChildDocumentsUriUsingTree(
            tree, DocumentsContract.getDocumentId(parent),
        )
        val projection = arrayOf(Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME, Document.COLUMN_MIME_TYPE)
        return resolver.query(uri, projection, null, null, null)?.use { cursor ->
            if (cursor.extras.getBoolean(DocumentsContract.EXTRA_LOADING)) throw IOException()
            if (cursor.extras.containsKey(DocumentsContract.EXTRA_ERROR)) throw IOException()
            buildList {
                while (cursor.moveToNext()) {
                    val child = DocumentsContract.buildDocumentUriUsingTree(tree, cursor.getString(0))
                    add(Entry(child, cursor.getString(1), cursor.getString(2) == Document.MIME_TYPE_DIR))
                }
            }
        } ?: throw IOException()
    }

    private fun child(parent: Uri, name: String, directory: Boolean): Uri? {
        val entries = children(parent).filter { it.name == name }
        if (entries.size > 1 || entries.any { it.directory != directory }) throw IOException()
        return entries.singleOrNull()?.uri
    }

    private fun name(uri: Uri): String {
        val projection = arrayOf(Document.COLUMN_DISPLAY_NAME)
        return resolver.query(uri, projection, null, null, null)?.use {
            if (it.moveToFirst()) it.getString(0) else null
        } ?: throw IOException()
    }

    private fun directory(parts: List<String> = components, create: Boolean = false): Uri =
        parts.fold(root()) { parent, part ->
            child(parent, part, true)
                ?: if (create) newChild(parent, part, Document.MIME_TYPE_DIR) else throw MissingSyncDocument()
        }

    private fun newChild(parent: Uri, name: String, mime: String): Uri {
        val uri = DocumentsContract.createDocument(resolver, parent, mime, name) ?: throw IOException()
        return if (name(uri) == name) uri else rename(uri, name)
    }

    private fun rename(uri: Uri, name: String): Uri {
        val renamed = DocumentsContract.renameDocument(resolver, uri, name) ?: throw IOException()
        if (name(renamed) != name) throw IOException()
        return renamed
    }

    private fun delete(uri: Uri) {
        if (!DocumentsContract.deleteDocument(resolver, uri)) throw IOException()
    }

    private fun open(uri: Uri, mode: String): ParcelFileDescriptor =
        resolver.openFileDescriptor(uri, mode) ?: throw IOException()

    private fun backup(target: Publication): Uri? {
        val backups = children(target.parent).filter { !it.directory && it.name.startsWith(target.previous) }
        if (backups.size > 1) throw IOException()
        return backups.singleOrNull()?.uri
    }

    private fun openRead(): ParcelFileDescriptor {
        val parent = directory(components.dropLast(1))
        val name = components.last()
        val target = if (name == join) joinPublication(parent) else logPublication(parent, name)
        val uri = child(parent, name, false) ?: target?.let(::backup)
        return open(uri ?: throw MissingSyncDocument(), "r")
    }

    private fun openLog(): ParcelFileDescriptor {
        val parent = directory(components.dropLast(1))
        val name = components.last()
        val uri = child(parent, name, false)
            ?: logPublication(parent, name)?.let(::backup)?.let { rename(it, name) }
            ?: newChild(parent, name, "application/octet-stream")
        return open(uri, "rw")
    }

    private fun documentHash(uri: Uri?): String {
        if (uri == null) return "absent"
        val digest = MessageDigest.getInstance("SHA-256")
        ParcelFileDescriptor.AutoCloseInputStream(open(uri, "r")).use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        return android.util.Base64.encodeToString(digest.digest(), android.util.Base64.NO_WRAP)
    }

    private fun stage(target: Publication): JSObject {
        val attempt = UUID.randomUUID().toString()
        val hash = documentHash(child(target.parent, target.name, false) ?: backup(target))
        val staged = newChild(target.parent, target.pending + attempt, "application/octet-stream")
        try {
            return descriptor(open(staged, "rw"), JSObject().put("token", "$attempt:$hash"))
        } catch (error: Exception) {
            runCatching { delete(staged) }
            throw error
        }
    }

    private fun publish(target: Publication, token: String) {
        val (attempt, expected) = token.split(':', limit = 2)
        require(UUID.fromString(attempt).toString() == attempt)
        val (parent, name, pending, previous) = target
        val staged = child(parent, pending + attempt, false) ?: throw IOException()
        val current = child(parent, name, false)
        val fallback = if (current == null) backup(target) else null
        if (documentHash(current ?: fallback) != expected) {
            delete(staged)
            throw IOException()
        }
        val backup = current?.let { rename(it, previous + attempt) }
        try {
            // A path-derived document ID may have referred to a newer canonical file by the time
            // rename ran. Keep those bytes and refuse to publish over them.
            if (backup != null && documentHash(backup) != expected) throw IOException()
            if (child(parent, name, false) != null) throw IOException()
            rename(staged, name)
        } catch (error: Exception) {
            runCatching {
                if (backup != null && child(parent, name, false) == null) rename(backup, name)
            }
            throw error
        }
        // Publication succeeded. A failed cleanup can leave a previous version for a later retry.
        runCatching { (backup ?: fallback)?.let(::delete) }
    }

    private fun discard(target: Publication, token: String) {
        val attempt = token.substringBefore(':')
        require(UUID.fromString(attempt).toString() == attempt)
        child(target.parent, target.pending + attempt, false)?.let(::delete)
    }

    private fun listedName(name: String): String {
        val prefix = ".rspass-log-previous-"
        if (!name.startsWith(prefix)) return name
        val ids = name.removePrefix(prefix)
        val device = ids.take(36)
        val attempt = ids.getOrNull(36)?.takeIf { it == '-' }?.let { ids.drop(37) } ?: return name
        return if (listOf(device, attempt).all { runCatching { UUID.fromString(it).toString() }.getOrNull() == it }) {
            "$device.log"
        } else {
            name
        }
    }

    fun run(operation: String, token: String?): JSObject = when (operation) {
        "name" -> JSObject().put("name", name(directory()))
        "directories", "files" -> {
            val entries = children(directory()).filter { it.directory == (operation == "directories") }
            val names = if (operation == "files") entries.map { listedName(it.name) }.distinct() else entries.map { it.name }
            JSObject().put("names", JSONArray(names))
        }
        "mkdir" -> {
            directory(create = true)
            JSObject()
        }
        "publish", "publishLog" -> {
            publish(if (operation == "publish") joinPublication() else logPublication(), requireNotNull(token))
            JSObject()
        }
        "discard", "discardLog" -> {
            discard(if (operation == "discard") joinPublication() else logPublication(), requireNotNull(token))
            JSObject()
        }
        "read" -> descriptor(openRead())
        "log" -> descriptor(openLog())
        "stage" -> stage(joinPublication())
        "stageLog" -> stage(logPublication())
        else -> throw IOException()
    }

    private fun descriptor(file: ParcelFileDescriptor, reply: JSObject = JSObject()): JSObject = file.use {
        reply.put("fd", it.fd)
        it.detachFd()
        reply
    }
}
