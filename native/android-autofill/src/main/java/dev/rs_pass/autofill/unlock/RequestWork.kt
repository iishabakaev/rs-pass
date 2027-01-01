package dev.rs_pass.autofill.unlock

import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutorService

/** One activity owns this queue. UI decisions, cancellation and queue shutdown run on main. */
internal class RequestWork(
    private val worker: ExecutorService,
    private val post: (() -> Unit) -> Unit,
) {
    @Volatile private var closed = false
    private var writing = false

    val active: Boolean get() = !closed

    @Synchronized
    fun <T> submit(done: (Result<T>) -> Unit, discard: (T) -> Unit = {}, work: () -> T) {
        if (closed) return
        worker.execute {
            if (closed) return@execute
            val result = runCatching(work)
            post {
                if (closed) result.onSuccess(discard) else done(result)
            }
        }
    }

    /** The worker's last step before a write. Once claimed, cancellation only drops the reply. */
    @Synchronized
    fun beginWrite() {
        if (closed || writing) throw CancellationException()
        writing = true
    }

    @Synchronized
    fun stop(release: () -> Unit) {
        if (closed) return
        closed = true
        worker.execute { release() }
        worker.shutdown()
    }
}
