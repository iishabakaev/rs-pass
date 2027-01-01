package dev.rs_pass.autofill

import dev.rs_pass.autofill.fill.PasswordFields
import dev.rs_pass.autofill.unlock.BiometricPolicy
import dev.rs_pass.autofill.unlock.MasterPasswordRequired
import dev.rs_pass.autofill.unlock.PendingSave
import dev.rs_pass.autofill.unlock.RequestWork
import dev.rs_pass.autofill.unlock.SaveOffers
import dev.rs_pass.autofill.unlock.commitLogin
import dev.rs_pass.ffi.CredentialKind
import dev.rs_pass.ffi.LoginSave
import dev.rs_pass.ffi.Suggestion
import java.util.concurrent.AbstractExecutorService
import java.util.concurrent.TimeUnit

/** Host scenarios. Explicitly drain worker and UI queues at each cancellation boundary. */
private class Queue : AbstractExecutorService() {
    val tasks = ArrayDeque<Runnable>()
    private var stopped = false

    override fun execute(command: Runnable) {
        check(!stopped)
        tasks.addLast(command)
    }

    override fun shutdown() { stopped = true }
    override fun shutdownNow(): List<Runnable> = error("in-flight work must finish")
    override fun isShutdown() = stopped
    override fun isTerminated() = stopped && tasks.isEmpty()
    override fun awaitTermination(timeout: Long, unit: TimeUnit) = isTerminated
    fun next() = tasks.removeFirst().run()
}

private fun cancelledDecision(barrier: Int) {
    val worker = Queue()
    val ui = Queue()
    val first = RequestWork(worker) { ui.execute(it) }
    val secondWorker = Queue()
    val second = RequestWork(secondWorker) { ui.execute(it) }
    var writes = 0
    var replies = 0
    var releases = 0
    var decisions = 0
    val approve = {
        first.submit({ _: Result<Unit> -> replies++ }) {
            first.beginWrite()
            writes++
            Unit
        }
    }
    first.submit({ _: Result<Unit> -> decisions++; approve() }) { Unit }
    if (barrier >= 1) worker.next() // check or place completed, response pending
    if (barrier >= 2) ui.next() // confirmation queued a write
    if (barrier >= 3) worker.next() // already committed
    first.stop { releases++ }
    first.stop { releases++ }
    approve() // a late tap on the dismissed chooser
    second.submit({ result -> check(result.getOrThrow() == "second"); replies++ }) {
        second.beginWrite()
        "second"
    }
    while (worker.tasks.isNotEmpty()) worker.next()
    secondWorker.next()
    while (ui.tasks.isNotEmpty()) ui.next()
    check(replies == 1 && releases == 1 && worker.isTerminated)
    check(decisions == if (barrier >= 2) 1 else 0)
    check(writes == if (barrier == 3) 1 else 0)
    second.stop {}
    secondWorker.next()
}

private fun lateUnlock() {
    val worker = Queue()
    val ui = Queue()
    val request = RequestWork(worker) { ui.execute(it) }
    var closes = 0
    request.submit({ error("late unlock must not open a dialog") }, { _: String -> closes++ }) { "account" }
    worker.next()
    request.stop {}
    worker.next()
    ui.next()
    check(closes == 1 && worker.isTerminated)
}

private fun pendingAccounts() {
    var now = 0L
    val timers = mutableListOf<() -> Unit>()
    val pending = SaveOffers({ now }) { _, expire -> timers.add(expire) }
    fun capture(profile: String) = pending.put(PendingSave.Login("https://example.test", "login", "sample", true, profile = profile))
    val stale = capture("A")
    check(pending.take(stale)?.belongsTo("B") == false)
    val a = capture("A")
    val b = capture("B")
    pending.clear(a)
    timers[1]()
    check(pending.take(a) == null && pending.take(b)?.belongsTo("B") == true && pending.take(b) == null)
    val expired = capture("B")
    now += 600_000
    check(!pending.waiting(expired) && pending.take(expired) == null)
    val unopened = capture("A")
    timers.last()()
    check(pending.take(unopened) == null)
    check(!PendingSave.Login("u", "n", "p", false).belongsTo(null))
}

private fun biometricRetry() {
    var profile = "A"
    var failures = 4
    var clock = 0
    val policy = BiometricPolicy({ profile }, { failures < 5 && clock < 10 }, { failures++ })
    var prompts = 0
    fun attempt(prompt: () -> Unit): Boolean = try {
        policy.requireAllowed("A")
        prompts++
        prompt()
        policy.requireAllowed("A")
        true
    } catch (_: MasterPasswordRequired) {
        false
    }
    check(!attempt { policy.recordFailure("A") })
    check(!attempt {} && prompts == 1 && failures == 5)
    failures = 0 // master password reset in the policy store
    check(attempt {} && failures == 0)
    check(!attempt { clock = 10 } && !attempt {})
    clock = 0
    check(!attempt { profile = "B" } && !attempt {})
    check(prompts == 4 && failures == 0)
}

private fun changedPassword() {
    for (web in listOf(false, true)) {
        for (order in listOf("cnn", "ncn", "nnc", "nn", "c")) {
            val fields = PasswordFields<Int>()
            for ((id, type) in order.withIndex()) {
                val new = type == 'n'
                val hints = if (web) emptyList() else listOf(if (new) "newpassword" else "password")
                val html = if (!web) emptyList() else listOf(if (new) "new-password" else "current-password")
                fields.add(id, hints, html)
            }
            check(fields.current == order.indices.filter { order[it] == 'c' })
            val values = order.map { if (it == 'n') "B" else "A" }.toMutableList()
            check(fields.submitted(values::get) == if ('n' in order) "B" else "A")
            if ('n' in order) {
                val repeat = order.lastIndexOf('n')
                values[repeat] = "C"
                check(fields.submitted(values::get) == null)
                check(fields.submitted { if (it == repeat) null else values[it] } == null)
            }
        }
    }
}

private fun refreshFailure() {
    var writes = 0
    var reports = 0
    var refreshes = 0
    fun refresh() { refreshes++; error("index unavailable") }
    for (id in listOf("new", "updated")) {
        val result = commitLogin({ writes++; LoginSave(id, true) }, ::refresh) { reports++ }
        check(result.itemId == id)
    }
    commitLogin({ LoginSave("stored", false) }, ::refresh) { reports++ }
    check(runCatching { commitLogin({ error("write failed") }, ::refresh) { reports++ } }.isFailure)
    check(writes == 2 && refreshes == 2 && reports == 2)
}

private fun duplicateLabels() {
    fun row(vault: String, kind: CredentialKind) = Suggestion(
        vaultId = vault, itemId = "item", title = "Account", username = "login",
        kind = kind, rpId = "", credentialId = byteArrayOf(), counterField = null,
        vaultName = "Work", site = "example.test",
    )
    for (kind in listOf(CredentialKind.PASSWORD, CredentialKind.COUNTER_CODE, CredentialKind.PASSKEY)) {
        val rows = listOf(row("abcdef-A", kind), row("abcdef-B", kind))
        val labels = rows.map { it.displayTitle(rows) }
        check(labels.distinct().size == 2 && labels.all { it.contains("Work") && it.contains("example.test") })
        rows.forEach { it.vaultName = null; it.site = null }
        check(rows.all { it.displayTitle(rows) == "Account" })
    }
}

fun main() {
    for (barrier in 0..3) cancelledDecision(barrier)
    lateUnlock()
    pendingAccounts()
    biometricRetry()
    changedPassword()
    refreshFailure()
    duplicateLabels()
    println("Android request scenarios passed")
}
