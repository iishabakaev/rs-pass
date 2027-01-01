package dev.rs_pass.autofill.keys

import android.content.Context
import android.os.Build
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import java.io.File
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher

/**
 * Biometric KEK per vault id: Keystore key `rs-pass-kek-<id>` (strong biometrics on every use,
 * invalidated by new enrolment), KEK ciphertext in no-backup files. Both directions need a
 * `BiometricPrompt` with the returned cipher (symmetric Keystore keys gate encryption too).
 */
class BiometricKeys(context: Context) {
    private val dir = File(context.noBackupFilesDir, "biometric")

    fun exists(id: String): Boolean = file(id).isFile && Keystore.key(alias(id)) != null

    /** Fresh key for `id`; seal with [seal] after the prompt authorized the cipher. */
    fun encryptor(id: String): Cipher {
        delete(id)
        val key = Keystore.generate(alias(id)) {
            setUserAuthenticationRequired(true)
            setInvalidatedByBiometricEnrollment(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            } else {
                @Suppress("DEPRECATION")
                setUserAuthenticationValidityDurationSeconds(-1)
            }
        }
        return Keystore.encryptor(key)
    }

    fun seal(id: String, cipher: Cipher, kek: ByteArray) = Keystore.write(file(id), cipher, kek)

    /** @throws KeyInvalidatedException if the key or its file is gone or unusable. */
    fun decryptor(id: String): Cipher {
        val key = Keystore.key(alias(id))
        val sealed = Keystore.read(file(id))
        if (key == null || sealed == null) throw invalidated(id)
        return try {
            Keystore.decryptor(key, sealed.first)
        } catch (_: KeyPermanentlyInvalidatedException) {
            throw invalidated(id)
        }
    }

    /** KEK after the prompt authorized `cipher`; caller zeroes it. */
    fun open(id: String, cipher: Cipher): ByteArray {
        val sealed = Keystore.read(file(id)) ?: throw invalidated(id)
        return try {
            cipher.doFinal(sealed.second)
        } catch (_: AEADBadTagException) {
            throw invalidated(id)
        }
    }

    fun delete(id: String) {
        file(id).delete()
        Keystore.delete(alias(id))
    }

    private fun invalidated(id: String): KeyInvalidatedException {
        delete(id)
        return KeyInvalidatedException()
    }

    private fun file(id: String) = File(dir, "${checked(id)}.kek")

    private fun alias(id: String) = "rs-pass-kek-${checked(id)}"

    private fun checked(id: String): String {
        require(id.isNotEmpty() && id.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' }) { "bad key id" }
        return id
    }
}
