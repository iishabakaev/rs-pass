package dev.rs_pass.autofill.unlock

/**
 * One code-list lifetime. Cancellation and the worker's consumption claim share a lock.
 * After consumption starts, a cancelled request can skip a counter but cannot deliver it.
 * A finished delivery claim is terminal: later cancellation cannot withdraw the OS result.
 */
internal class CodeRequest {
    private enum class Phase { LOADING, LISTING, CONFIRMING, CONSUMING, FINISHED, CANCELLED }
    private var phase = Phase.LOADING

    fun listed(): Boolean = transition(Phase.LOADING, Phase.LISTING)
    fun confirm(): Boolean = transition(Phase.LISTING, Phase.CONFIRMING)
    fun consume(): Boolean = transition(Phase.CONFIRMING, Phase.CONSUMING)
    fun finish(): Boolean = transition(Phase.CONSUMING, Phase.FINISHED)

    @Synchronized
    fun cancel(): Boolean {
        if (phase == Phase.FINISHED || phase == Phase.CANCELLED) return false
        phase = Phase.CANCELLED
        return true
    }

    @Synchronized
    private fun transition(from: Phase, to: Phase): Boolean {
        if (phase != from) return false
        phase = to
        return true
    }
}
