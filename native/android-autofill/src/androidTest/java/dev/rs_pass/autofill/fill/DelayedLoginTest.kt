package dev.rs_pass.autofill.fill

import android.view.View
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import dev.rs_pass.autofill.unlock.PendingSave
import dev.rs_pass.ffi.Target
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class DelayedLoginTest {
    @Test
    fun onlyTheNamedNativeFieldFromTheSamePackageCanJoinThePasswordStep() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val usernameId = View(context).autofillId
        val passwordId = View(context).autofillId
        val app = Target.App("com.example.signin")
        val otherApp = Target.App("com.example.other")
        val site = Target.Web("https://example.com")
        val first = FillTarget(app, listOf(usernameId), emptyList(), usernameStep = usernameId)
        val last = FillTarget(app, emptyList(), listOf(passwordId), passwordStep = passwordId)
        val ordinary = FillTarget(app, emptyList(), listOf(passwordId))
        val other = FillTarget(otherApp, emptyList(), listOf(passwordId), passwordStep = passwordId)
        val web = FillTarget(site, emptyList(), listOf(passwordId), passwordStep = passwordId)

        assertTrue(DelayedLogin.matches(first, last, usernameId))
        assertFalse(DelayedLogin.matches(first, last, passwordId))
        assertFalse(DelayedLogin.matches(first, ordinary, usernameId))
        assertFalse(DelayedLogin.matches(first, other, usernameId))
        assertFalse(DelayedLogin.matches(first, web, usernameId))
    }

    @Test
    fun webStepsRequireTheSamePackageOriginAndBoundUsernameField() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val user = View(context).autofillId
        val password = View(context).autofillId
        val host = "com.example.browser"
        val origin = "https://login.example.test"
        val first = FillTarget(Target.Web(origin), listOf(user), emptyList(), usernameStep = user, packageName = host)
        fun last(page: String = origin, app: String = host) =
            FillTarget(Target.Web(page), emptyList(), listOf(password), passwordStep = password, packageName = app)
        assertTrue(DelayedLogin.matches(first, last(), user))
        assertFalse(DelayedLogin.matches(first, last(), password))
        assertFalse(DelayedLogin.matches(first, last(app = "com.example.another"), user))
        for (other in listOf("http://login.example.test", "https://example.test", "$origin:8443")) {
            assertFalse(DelayedLogin.matches(first, last(page = other), user))
        }
    }

    @Test
    fun staleUnlockCannotTakeOrClearTheNewerSystemOffer() {
        val oldLogin = PendingSave.Login("androidapp://com.example.old", "first", "one", true)
        val newLogin = PendingSave.Login("androidapp://com.example.new", "second", "two", true)
        val oldId = PendingSave.put(oldLogin)
        val newId = PendingSave.put(newLogin)
        try {
            assertFalse(PendingSave.waiting(oldId))
            assertNull(PendingSave.take(oldId))
            PendingSave.clear(oldId)
            assertTrue(PendingSave.waiting(newId))
            assertSame(newLogin, PendingSave.take(newId))
            assertNull(PendingSave.take(newId))
        } finally {
            PendingSave.clear(newId)
        }
    }
}
