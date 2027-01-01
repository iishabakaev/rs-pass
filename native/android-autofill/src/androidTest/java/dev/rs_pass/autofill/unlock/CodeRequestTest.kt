package dev.rs_pass.autofill.unlock

import androidx.test.ext.junit.runners.AndroidJUnit4
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class CodeRequestTest {
    @Test
    fun cancellationBeforeSelectionOrConfirmationNeverClaimsConsumption() {
        val loading = CodeRequest()
        assertTrue(loading.cancel())
        assertFalse(loading.listed())
        assertFalse(loading.confirm())
        assertFalse(loading.consume())

        val confirming = CodeRequest()
        assertTrue(confirming.listed())
        assertTrue(confirming.confirm())
        assertTrue(confirming.cancel())
        assertFalse(confirming.consume())
        assertFalse(confirming.finish())
    }

    @Test
    fun repeatedPicksAndWorkersCanClaimOnlyOneConsumption() {
        val request = CodeRequest()
        assertTrue(request.listed())
        assertTrue(request.confirm())
        assertFalse(request.confirm())
        val ready = CountDownLatch(2)
        val start = CountDownLatch(1)
        val claims = AtomicInteger()
        val workers = List(2) {
            Thread {
                ready.countDown()
                start.await()
                if (request.consume()) claims.incrementAndGet()
            }.apply { start() }
        }
        ready.await()
        start.countDown()
        workers.forEach { it.join() }
        assertEquals(1, claims.get())
        assertTrue(request.finish())
        assertFalse(request.finish())
    }

    @Test
    fun cancellationDiscardsCommittedCodeUntilDeliveryHasBeenClaimed() {
        val pending = consuming()
        assertTrue(pending.cancel())
        assertFalse(pending.finish())
        assertFalse(pending.consume())

        val delivered = consuming()
        assertTrue(delivered.finish())
        assertFalse(delivered.cancel())
        assertFalse(delivered.consume())
    }

    private fun consuming() = CodeRequest().also {
        assertTrue(it.listed())
        assertTrue(it.confirm())
        assertTrue(it.consume())
    }
}
