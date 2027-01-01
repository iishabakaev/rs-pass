package dev.rs_pass.autofill.keys

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Key gone or unusable (biometrics changed, Keystore reset); the plugin rejects with this text. */
class KeyInvalidatedException : Exception("invalidated")

/**
 * AES-256-GCM keys in the Android Keystore and the `iv || ciphertext` files they seal
 * (docs/tech/crypto.md § Mobile device keys).
 */
internal object Keystore {
    private const val PROVIDER = "AndroidKeyStore"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val IV_LEN = 12
    private const val TAG_BITS = 128

    private fun store(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    fun key(alias: String): SecretKey? = store().getKey(alias, null) as SecretKey?

    fun delete(alias: String) = store().deleteEntry(alias)

    /** StrongBox when the device has one, else the TEE. */
    fun generate(alias: String, configure: KeyGenParameterSpec.Builder.() -> Unit): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        fun spec(strongBox: Boolean) =
            KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .apply(configure)
                .apply { if (strongBox) setIsStrongBoxBacked(true) }
                .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                generator.init(spec(strongBox = true))
                return generator.generateKey()
            } catch (_: StrongBoxUnavailableException) {
                // No StrongBox: TEE key below.
            }
        }
        generator.init(spec(strongBox = false))
        return generator.generateKey()
    }

    fun encryptor(key: SecretKey): Cipher =
        Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }

    fun decryptor(key: SecretKey, iv: ByteArray): Cipher =
        Cipher.getInstance(TRANSFORMATION).apply {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        }

    /** Seals `plain` with an initialized encryptor into `file` (atomic replace). */
    fun write(file: File, cipher: Cipher, plain: ByteArray) {
        val sealed = cipher.iv + cipher.doFinal(plain)
        file.parentFile?.mkdirs()
        val tmp = File(file.path + ".tmp")
        tmp.writeBytes(sealed)
        check(tmp.renameTo(file)) { "rename failed" }
    }

    /** `(iv, ciphertext)` of a sealed file, or null when absent or malformed. */
    fun read(file: File): Pair<ByteArray, ByteArray>? {
        if (!file.isFile) return null
        val bytes = file.readBytes()
        if (bytes.size <= IV_LEN) return null
        return bytes.copyOfRange(0, IV_LEN) to bytes.copyOfRange(IV_LEN, bytes.size)
    }
}
