package dev.rs_pass.autofill.keys

import android.content.Context
import android.os.Build
import java.io.File
import java.security.GeneralSecurityException
import java.security.SecureRandom

/**
 * Device suggest key for locked suggestions: 32 random bytes sealed by the Keystore key
 * `rs-pass-index` (no user auth, unlocked device only), ciphertext in no-backup files.
 */
class SuggestKey(context: Context) {
    private val file = File(context.noBackupFilesDir, "suggest.key")

    /** The key, or null if none was created or the device is locked. Caller zeroes it. */
    fun load(): ByteArray? {
        val key = Keystore.key(ALIAS) ?: return null
        val (iv, sealed) = Keystore.read(file) ?: return null
        return try {
            Keystore.decryptor(key, iv).doFinal(sealed)
        } catch (_: GeneralSecurityException) {
            null
        }
    }

    /**
     * The key, created on first use. An unreadable key is replaced: the app re-seals the
     * locked index after every unlock. Caller zeroes it.
     */
    fun loadOrCreate(): ByteArray {
        load()?.let { return it }
        delete()
        val key = Keystore.generate(ALIAS) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) setUnlockedDeviceRequired(true)
        }
        val fresh = ByteArray(32).also(SecureRandom()::nextBytes)
        Keystore.write(file, Keystore.encryptor(key), fresh)
        return fresh
    }

    fun delete() {
        file.delete()
        Keystore.delete(ALIAS)
    }

    private companion object {
        const val ALIAS = "rs-pass-index"
    }
}
