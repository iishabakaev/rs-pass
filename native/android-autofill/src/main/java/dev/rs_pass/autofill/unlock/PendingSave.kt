package dev.rs_pass.autofill.unlock

import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import java.util.UUID

/**
 * One in-memory login from a system save offer. A stale unlock activity cannot take or clear
 * a newer request.
 */
object PendingSave {
    class Login(
        val url: String, val username: String, val password: String, val needsConfirmation: Boolean,
        val packageName: String = "", val profile: String? = null,
    ) {
        fun belongsTo(current: String?): Boolean = !profile.isNullOrEmpty() && profile == current
    }

    private val offers = SaveOffers(SystemClock::elapsedRealtime) { delay, expire ->
        check(Handler(Looper.getMainLooper()).postDelayed(expire, delay))
    }

    fun waiting(id: String): Boolean = offers.waiting(id)
    fun put(login: Login): String = offers.put(login)
    fun take(id: String): Login? = offers.take(id)
    fun clear(id: String) = offers.clear(id)
}

internal class SaveOffers(
    private val now: () -> Long,
    private val schedule: (Long, () -> Unit) -> Unit,
) {
    private class Entry(val id: String, val login: PendingSave.Login, val expires: Long)
    private var pending: Entry? = null

    @Synchronized
    fun waiting(id: String): Boolean {
        val entry = pending ?: return false
        if (now() >= entry.expires) pending = null
        return pending?.id == id
    }

    @Synchronized
    fun put(login: PendingSave.Login): String {
        val id = UUID.randomUUID().toString()
        val lifetime = 10 * 60_000L
        pending = null
        // The timer captures only the ID, never the submitted values.
        schedule(lifetime) { clear(id) }
        pending = Entry(id, login, now() + lifetime)
        return id
    }

    @Synchronized
    fun take(id: String): PendingSave.Login? {
        if (!waiting(id)) return null
        val login = pending?.login
        pending = null
        return login
    }

    @Synchronized
    fun clear(id: String) {
        if (pending?.id == id) pending = null
    }
}
