package dev.rs_pass.autofill

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.RestrictionsManager
import android.provider.DocumentsContract
import android.util.Base64
import androidx.activity.result.ActivityResult
import androidx.appcompat.app.AppCompatActivity
import androidx.fragment.app.FragmentActivity
import app.tauri.PermissionState
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.Permission
import app.tauri.annotation.PermissionCallback
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Channel
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import dev.rs_pass.autofill.keys.BiometricKeys
import dev.rs_pass.autofill.keys.BiometricCancelledException
import dev.rs_pass.autofill.keys.BiometricNotRecognizedException
import dev.rs_pass.autofill.keys.BiometricSystemException
import dev.rs_pass.autofill.keys.KeyInvalidatedException
import dev.rs_pass.autofill.keys.SuggestKey
import dev.rs_pass.autofill.keys.authenticate
import dev.rs_pass.autofill.keys.biometricAvailable

const val WIDGET_GENERATOR_ACTION = "dev.rs_pass.desktop.GENERATOR_WIDGET"

@InvokeArg
internal class WidgetShortcutListener {
    lateinit var channel: Channel
}

@InvokeArg
class CopyArgs {
    lateinit var text: String
    var clearAfterMs: Long = 0
}

@InvokeArg
class DiagnosticShareArgs {
    lateinit var data: String
    var archive: Boolean = false
}

@InvokeArg
class PairingScanArgs {
    var scanId: Long = 0
    lateinit var title: String
    lateinit var cancel: String
}

@InvokeArg
class PairingScanId {
    var scanId: Long = 0
}

@InvokeArg
class KeyIdArgs {
    lateinit var id: String
}

@InvokeArg
class StoreKeyArgs {
    lateinit var id: String
    lateinit var key: String
}

@InvokeArg
class LoadKeyArgs {
    lateinit var id: String
    lateinit var title: String
}

@InvokeArg
class ImportFileArgs {
    lateinit var uri: String
}

@InvokeArg
class SyncFolderArgs {
    lateinit var path: String
    lateinit var operation: String
    var token: String? = null
}

/**
 * Rust-only OS glue of the shell (docs/tech/mobile.md § Tauri plugin `rs-pass`). Keys cross as
 * base64; byte copies are zeroed after use.
 */
@TauriPlugin(
    permissions = [Permission(alias = "pairingCamera", strings = [Manifest.permission.CAMERA])],
)
class RsPassPlugin(private val activity: Activity) : Plugin(activity) {
    private val clipboard = Clipboard(activity)
    private val diagnosticReport = DiagnosticReport(activity)
    private val suggestKey = SuggestKey(activity)
    private val biometricKeys = BiometricKeys(activity)
    private val autofill = AutofillSettings(activity)
    private val pairingScanner = PairingScanner(activity)
    private var pairingPermission: Invoke? = null
    private var syncFolderPicker: Invoke? = null

    private var widgetListener: Channel? = null
    private var widgetPending = false

    override fun onNewIntent(intent: Intent) {
        acceptWidgetShortcut(intent)
    }

    @Command
    fun widgetShortcutListen(invoke: Invoke) {
        val args = invoke.parseArgs(WidgetShortcutListener::class.java)
        activity.runOnUiThread {
            widgetListener = args.channel
            activity.intent?.let(::acceptWidgetShortcut)
            if (widgetPending) {
                widgetPending = false
                args.channel.send(JSObject())
            }
            invoke.resolve(JSObject())
        }
    }

    private fun acceptWidgetShortcut(intent: Intent) {
        if (intent.action != WIDGET_GENERATOR_ACTION) return
        intent.action = Intent.ACTION_MAIN
        val listener = widgetListener
        if (listener == null) widgetPending = true else listener.send(JSObject())
    }

    @Command
    fun managedSyncServer(invoke: Invoke) {
        val restrictions = activity.getSystemService(RestrictionsManager::class.java)
        val url = restrictions?.applicationRestrictions?.getString("syncServerUrl")
        val response = JSObject()
        if (url != null) response.put("url", url)
        invoke.resolve(response)
    }

    @Command
    fun syncFolderPick(invoke: Invoke) {
        activity.runOnUiThread {
            if (syncFolderPicker != null) {
                invoke.reject("sync folder picker already open")
                return@runOnUiThread
            }
            val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            val picker = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
                .addFlags(flags or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
            syncFolderPicker = invoke
            try {
                startActivityForResult(invoke, picker, "syncFolderPicked")
            } catch (_: Exception) {
                syncFolderPicker = null
                invoke.reject("sync folder unavailable")
            }
        }
    }

    @ActivityCallback
    fun syncFolderPicked(invoke: Invoke, result: ActivityResult) {
        if (syncFolderPicker !== invoke) return
        syncFolderPicker = null
        if (result.resultCode == Activity.RESULT_CANCELED) {
            invoke.resolve(JSObject())
            return
        }
        try {
            val data = requireNotNull(result.data)
            val uri = requireNotNull(data.data)
            require(result.resultCode == Activity.RESULT_OK)
            require(uri.scheme == "content" && DocumentsContract.isTreeUri(uri))
            val flags = Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
            require(data.flags and flags == flags)
            activity.contentResolver.takePersistableUriPermission(uri, flags)
            invoke.resolve(JSObject().put("path", uri.toString()))
        } catch (_: Exception) {
            invoke.reject("sync folder unavailable")
        }
    }

    @Command
    fun syncFolderIo(invoke: Invoke) {
        val resolver = activity.applicationContext.contentResolver
        SyncDocumentTree.worker.execute {
            try {
                val args = invoke.parseArgs(SyncFolderArgs::class.java)
                invoke.resolve(SyncDocumentTree(resolver, args.path).run(args.operation, args.token))
            } catch (_: MissingSyncDocument) {
                invoke.resolve(JSObject().put("missing", true))
            } catch (_: SecurityException) {
                invoke.resolve(JSObject().put("denied", true))
            } catch (_: Exception) {
                invoke.reject("sync folder unavailable")
            }
        }
    }

    @Command
    fun pairingScan(invoke: Invoke) {
        val args = invoke.parseArgs(PairingScanArgs::class.java)
        activity.runOnUiThread {
            if (pairingPermission != null) {
                invoke.reject("pairing camera unavailable")
            } else if (pairingScanner.begin(args, invoke)) {
                if (getPermissionState("pairingCamera") == PermissionState.GRANTED) {
                    pairingScanner.open(invoke, authorized = true)
                } else {
                    pairingPermission = invoke
                    try {
                        requestPermissionForAlias("pairingCamera", invoke, "pairingCameraPermission")
                    } catch (_: Exception) {
                        pairingPermission = null
                        pairingScanner.open(invoke, authorized = false)
                    }
                }
            }
        }
    }

    @PermissionCallback
    fun pairingCameraPermission(invoke: Invoke) {
        activity.runOnUiThread {
            if (pairingPermission === invoke) {
                pairingPermission = null
                pairingScanner.open(
                    invoke,
                    getPermissionState("pairingCamera") == PermissionState.GRANTED,
                )
            }
        }
    }

    @Command
    fun pairingScanCancel(invoke: Invoke) {
        val args = invoke.parseArgs(PairingScanId::class.java)
        activity.runOnUiThread {
            pairingScanner.cancel(args.scanId)
            invoke.resolve(JSObject())
        }
    }

    override fun onPause(activity: AppCompatActivity) {
        pairingScanner.pause()
    }

    override fun onStop(activity: AppCompatActivity) {
        pairingScanner.cancel()
    }

    override fun onDestroy(activity: AppCompatActivity) {
        pairingScanner.cancel()
    }

    @Command
    fun importOpenFile(invoke: Invoke) = openDocument(invoke, false)

    @Command
    fun attachmentOpenOutput(invoke: Invoke) = openDocument(invoke, true)

    private fun openDocument(invoke: Invoke, write: Boolean) {
        val response = try {
            val uri = android.net.Uri.parse(invoke.parseArgs(ImportFileArgs::class.java).uri)
            require(uri.scheme == "content")
            val resolver = activity.contentResolver
            val name = if (write) "" else pickedImportName(resolver, uri)
            val opened = if (write) {
                resolver.openFileDescriptor(uri, "wt") ?: throw java.io.IOException("document unavailable")
            } else {
                openPickedImport(resolver, uri)
            }
            opened.use { descriptor ->
                val reply = JSObject().put("name", name).put("fd", descriptor.fd)
                // The Rust caller in this process takes sole ownership of the returned descriptor.
                descriptor.detachFd()
                reply
            }
        } catch (_: Exception) {
            invoke.reject("document unavailable")
            return
        }
        invoke.resolve(response)
    }

    @Command
    fun clipboardCopy(invoke: Invoke) {
        val args = invoke.parseArgs(CopyArgs::class.java)
        clipboard.copy(args.text, args.clearAfterMs)
        invoke.resolve(JSObject())
    }

    @Command
    fun clipboardClearOwn(invoke: Invoke) {
        clipboard.clearOwn()
        invoke.resolve(JSObject())
    }

    @Command
    fun diagnosticShare(invoke: Invoke) {
        val args = try {
            invoke.parseArgs(DiagnosticShareArgs::class.java)
        } catch (_: Exception) {
            invoke.reject("diagnostic share failed")
            return
        }
        activity.runOnUiThread {
            try {
                diagnosticReport.share(Base64.decode(args.data, Base64.NO_WRAP), args.archive)
                invoke.resolve(JSObject())
            } catch (_: Exception) {
                invoke.reject("diagnostic share failed")
            }
        }
    }

    @Command
    fun suggestKey(invoke: Invoke) {
        resolveKey(invoke, suggestKey.loadOrCreate())
    }

    @Command
    fun suggestKeyDelete(invoke: Invoke) {
        suggestKey.delete()
        invoke.resolve(JSObject())
    }

    @Command
    fun biometricStatus(invoke: Invoke) {
        invoke.resolve(
            JSObject().put("available", biometricAvailable(activity)).put("face", false),
        )
    }

    /** Prompts too: the Keystore key needs biometrics for encryption as well. */
    @Command
    fun biometricStore(invoke: Invoke) = biometricCall(invoke) {
        val args = invoke.parseArgs(StoreKeyArgs::class.java)
        val kek = Base64.decode(args.key, Base64.NO_WRAP)
        try {
            val cipher = biometricKeys.encryptor(args.id)
            prompt(invoke, activity.getString(R.string.biometric_store_title), cipher, { kek.fill(0) }) { authorized ->
                biometricKeys.seal(args.id, authorized, kek)
                invoke.resolve(JSObject())
            }
        } catch (e: Exception) {
            kek.fill(0)
            throw e
        }
    }

    @Command
    fun biometricLoad(invoke: Invoke) = biometricCall(invoke) {
        val args = invoke.parseArgs(LoadKeyArgs::class.java)
        val cipher = biometricKeys.decryptor(args.id)
        prompt(invoke, args.title, cipher) { authorized ->
            resolveKey(invoke, biometricKeys.open(args.id, authorized))
        }
    }

    @Command
    fun biometricDelete(invoke: Invoke) = biometricCall(invoke) {
        biometricKeys.delete(invoke.parseArgs(KeyIdArgs::class.java).id)
        invoke.resolve(JSObject())
    }

    @Command
    fun autofillStatus(invoke: Invoke) {
        invoke.resolve(
            JSObject().put("supported", autofill.supported).put("enabled", autofill.enabled),
        )
    }

    @Command
    fun autofillOpenSettings(invoke: Invoke) {
        autofill.open()
        invoke.resolve(JSObject())
    }

    private fun prompt(
        invoke: Invoke,
        title: String,
        cipher: javax.crypto.Cipher,
        finished: () -> Unit = {},
        use: (javax.crypto.Cipher) -> Unit,
    ) {
        (activity as FragmentActivity).authenticate(title, cipher) { result ->
            try {
                use(result.getOrThrow())
            } catch (e: Exception) {
                rejectBiometric(invoke, e)
            } finally {
                finished()
            }
        }
    }

    private fun biometricCall(invoke: Invoke, body: () -> Unit) {
        try {
            body()
        } catch (e: Exception) {
            rejectBiometric(invoke, e)
        }
    }

    private fun rejectBiometric(invoke: Invoke, error: Exception) {
        val code = when (error) {
            is BiometricCancelledException -> "BIO:CANCELLED"
            is BiometricNotRecognizedException -> error.status?.let { "BIO:NOTRECOGNIZED:$it" } ?: "BIO:NOTRECOGNIZED"
            is BiometricSystemException -> "BIO:FAILED:${error.status}"
            is KeyInvalidatedException -> "KS:INVALIDATED"
            else -> "KS:FAILED"
        }
        invoke.reject("key store failed", code)
    }

    private fun resolveKey(invoke: Invoke, key: ByteArray) {
        try {
            invoke.resolve(JSObject().put("key", Base64.encodeToString(key, Base64.NO_WRAP)))
        } finally {
            key.fill(0)
        }
    }
}
