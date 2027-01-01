package dev.rs_pass.autofill.unlock

/** Run on the unlock queue both before prompting and before using an authorized key. */
internal class BiometricPolicy(
    private val profile: () -> String?,
    private val allowed: (String) -> Boolean,
    private val failed: (String) -> Unit,
) {
    fun permits(id: String): Boolean = id.isNotEmpty() && profile() == id && allowed(id)

    fun requireAllowed(id: String) {
        if (!permits(id)) throw MasterPasswordRequired()
    }

    fun recordFailure(id: String) {
        if (profile() != id) throw MasterPasswordRequired()
        failed(id)
        requireAllowed(id)
    }
}

internal class MasterPasswordRequired : Exception()
