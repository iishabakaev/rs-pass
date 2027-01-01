package dev.rs_pass.e2e

import android.content.Intent
import android.view.KeyEvent
import android.widget.EditText
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.StaleObjectException
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.UiObject2
import androidx.test.uiautomator.Until
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * rs-pass fills a plain app login from a locked suggestion, fills a one-time code and saves
 * typed logins (docs/tech/mobile.md § End-to-end test). Expects a fresh rs-pass install
 * (`mise run e2e:android`).
 */
@RunWith(AndroidJUnit4::class)
class AutofillTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val device = UiDevice.getInstance(instrumentation)

    @Test
    fun fillsAppLogin() {
        shell("settings put secure autofill_service $RS_PASS/dev.rs_pass.autofill.fill.FillService")
        launchRsPass()
        createVault()
        addLogin()
        device.pressHome()

        // Suggest while locked: pick the locked suggestion, then unlock.
        fillLogin { pickThenUnlock() }
        fillMixed(indexed = true)

        // As with the setting off (the app deletes both): "Unlock rs-pass", then pick.
        shell("run-as $RS_PASS rm -rf $DATA/locked $DATA/no_backup/suggest.key")
        fillLogin {
            find(By.text("Unlock rs-pass"), SHORT).click()
            unlockInAutofill()
            find(By.text("$TITLE — $USERNAME"), SHORT).click()
        }

        fillMixed(indexed = false)
        fillCode()

        // Save offer for a new username: a second login for the app.
        saveLogin(NEW_USERNAME, NEW_PASSWORD)
        fillLogin(NEW_USERNAME, NEW_PASSWORD) {
            find(By.text("Unlock rs-pass"), SHORT).click()
            unlockInAutofill()
            find(By.textContains("— $NEW_USERNAME"), SHORT).click()
        }

        // Same username, another password: the login is updated, not duplicated.
        saveLogin(USERNAME, CHANGED_PASSWORD)
        fillLogin(USERNAME, CHANGED_PASSWORD) {
            find(By.text("Unlock rs-pass"), SHORT).click()
            unlockInAutofill()
            find(By.text("$TITLE — $USERNAME"), SHORT).click()
        }

        saveSplitLogin(confirm = false)
        fillLogin(USERNAME, CHANGED_PASSWORD) {
            find(By.text("Unlock rs-pass"), SHORT).click()
            unlockInAutofill()
            val known = find(By.text("$TITLE — $USERNAME"), SHORT)
            assertFalse("cancelled split login became a suggestion", device.hasObject(By.textContains(SPLIT_USERNAME)))
            known.click()
        }

        saveSplitLogin(confirm = true)
        fillLogin(SPLIT_USERNAME, SPLIT_PASSWORD) {
            find(By.text("Unlock rs-pass"), SHORT).click()
            unlockInAutofill()
            find(By.textContains("— $SPLIT_USERNAME"), SHORT).click()
        }

        fillCounterCodes()

        unlockMainVault()
        fillStandaloneCounter()
    }

    /** A code selection cannot fill login fields, and choosing a login preserves the code. */
    private fun fillMixed(indexed: Boolean) {
        val intent = Intent(instrumentation.targetContext, LoginActivity::class.java).putExtra("mixed", true)
        ActivityScenario.launch<LoginActivity>(intent).use { scenario ->
            input(PACKAGE, "Code").click()
            find(By.text("One-time code — unlock rs-pass"), SHORT).click()
            unlockInAutofill(waitForResult = false)
            find(By.text("$TITLE — $USERNAME"), ARGON2).click()
            waitForUnlockResult()
            val code = waitFor(SHORT) {
                var value = ""
                scenario.onActivity { value = it.code.text.toString() }
                value.takeIf { it.matches(Regex("[0-9]{6}")) }
            }
            scenario.onActivity {
                assertTrue(it.username.text.isEmpty())
                assertTrue(it.password.text.isEmpty())
            }
            input(PACKAGE, "Username").click()
            if (indexed) pickThenUnlock() else {
                find(By.text("Unlock rs-pass"), SHORT).click()
                unlockInAutofill(waitForResult = false)
                find(By.text("$TITLE — $USERNAME"), ARGON2).click()
                waitForUnlockResult()
            }
            waitFor(SHORT) { scenario.username().takeIf { it.isNotEmpty() } }
            scenario.onActivity {
                assertEquals(USERNAME, it.username.text.toString())
                assertTrue("wrong mixed-form password", it.password.text.toString() == ITEM_PASSWORD)
                assertTrue("login selection changed the code", it.code.text.toString() == code)
            }
        }
    }

    /** Code field: "One-time code — unlock rs-pass", unlock, pick the login with the TOTP. */
    private fun fillCode() {
        val scenario = ActivityScenario.launch(CodeActivity::class.java)
        input(PACKAGE, "Code").click()
        find(By.text("One-time code — unlock rs-pass"), SHORT).click()
        unlockInAutofill(waitForResult = false)
        find(By.text("$TITLE — $USERNAME"), ARGON2).click()
        waitForUnlockResult()
        val code = waitFor(SHORT) {
            var text = ""
            scenario.onActivity { text = it.code.text.toString() }
            text.takeIf { it.isNotEmpty() }
        }
        assertTrue("six-digit code, got ${code.length} chars", code.matches(Regex("\\d{6}")))
        scenario.close()
    }

    /** Cancelling the native confirmation keeps counter zero; each later request commits once. */
    private fun fillCounterCodes() {
        unlockMainVault()
        addLogin(HOTP_TITLE, HOTP_URI, HOTP_USERNAME)
        device.pressHome()

        val cancelled = openCounterCode()
        find(By.res("android", "button2"), SHORT).click()
        waitForUnlockResult()
        cancelled.onActivity { assertEquals("", it.code.text.toString()) }
        cancelled.close()

        for (expected in listOf("755224", "287082")) {
            val scenario = openCounterCode()
            find(By.res("android", "button1"), SHORT).click()
            waitForUnlockResult()
            waitFor(SHORT) {
                var text = ""
                scenario.onActivity { text = it.code.text.toString() }
                text.takeIf { it.isNotEmpty() }
            }
            scenario.onActivity { assertEquals(expected, it.code.text.toString()) }
            scenario.close()
        }
    }

    /** A code with no login URL is selected separately and confirmed for the original app. */
    private fun fillStandaloneCounter() {
        newItem("One-time password")
        type("Title", "Separate counter")
        type("Setup key or otpauth URI", HOTP_URI)
        click("Save")
        find(By.text("Separate counter"))
        device.pressHome()
        ActivityScenario.launch(CodeActivity::class.java).use { scenario ->
            input(PACKAGE, "Code").click()
            find(By.text("One-time code — unlock rs-pass"), SHORT).click()
            unlockInAutofill(waitForResult = false)
            find(By.res("android", "button3"), ARGON2).click()
            find(By.textContains("Separate counter"), SHORT).click()
            find(By.textContains(PACKAGE), SHORT)
            find(By.res("android", "button1"), SHORT).click()
            waitForUnlockResult()
            waitFor(SHORT) {
                var matches = false
                scenario.onActivity { matches = it.code.text.toString() == "755224" }
                true.takeIf { matches }
            }
        }
        unlockMainVault()
    }

    private fun openCounterCode(): ActivityScenario<CodeActivity> {
        val scenario = ActivityScenario.launch(CodeActivity::class.java)
        input(PACKAGE, "Code").click()
        find(By.text("One-time code — unlock rs-pass"), SHORT).click()
        unlockInAutofill(waitForResult = false)
        find(By.text("$HOTP_TITLE — $HOTP_USERNAME\nHOTP · Generate next code"), ARGON2).click()
        find(By.text("Generate and fill next code?"), SHORT)
        return scenario
    }

    /** Types a login, leaves the screen, accepts the system save offer and unlocks rs-pass. */
    private fun saveLogin(username: String, password: String) {
        val scenario = ActivityScenario.launch(LoginActivity::class.java)
        input(PACKAGE, "Username").click()
        input(PACKAGE, "Username").text = username
        input(PACKAGE, "Password").text = password
        scenario.close()
        find(By.res("android", "autofill_save_yes"), SHORT).click()
        find(By.text("Unlock rs-pass to save"), SHORT)
        unlockInAutofill()
    }

    private fun saveSplitLogin(confirm: Boolean) {
        ActivityScenario.launch(SplitLoginActivity::class.java).use {
            input(PACKAGE, "Split username").click()
            find(By.text("Unlock rs-pass"), SHORT)
            input(PACKAGE, "Split username").text = SPLIT_USERNAME
            find(By.pkg(PACKAGE).text("Next")).click()
            input(PACKAGE, "Split password").click()
            find(By.text("Unlock rs-pass"), SHORT)
            input(PACKAGE, "Split password").text = SPLIT_PASSWORD
            find(By.pkg(PACKAGE).text("Sign in")).click()

            find(By.res("android", "autofill_save_yes"), SHORT).click()
            find(By.text("Unlock rs-pass to save"), SHORT)
            unlockInAutofill(waitForResult = false)
            find(By.text("Save this login for $PACKAGE?"), ARGON2)
            find(By.pkg(RS_PASS).text(SPLIT_USERNAME), SHORT)
            find(By.res("android", if (confirm) "button1" else "button2"), SHORT).click()
            waitForUnlockResult()
        }
    }

    private fun fillLogin(
        username: String = USERNAME,
        password: String = ITEM_PASSWORD,
        fill: () -> Unit,
    ) {
        val scenario = ActivityScenario.launch(LoginActivity::class.java)
        input(PACKAGE, "Username").click()
        fill()
        waitFor(SHORT) { scenario.username().takeIf { it.isNotEmpty() } }
        scenario.onActivity { activity ->
            assertEquals(username, activity.username.text.toString())
            assertEquals(password, activity.password.text.toString())
        }
        scenario.close()
    }

    private fun ActivityScenario<LoginActivity>.username(): String {
        var text = ""
        onActivity { text = it.username.text.toString() }
        return text
    }

    private fun pickThenUnlock() {
        find(By.text("$TITLE — $USERNAME"), SHORT).click()
        unlockInAutofill()
    }

    /** The app may resume in item detail, whose toolbar has no lock action. */
    private fun unlockMainVault() {
        launchRsPass()
        val locked = waitFor(SHORT) {
            when {
                device.hasObject(By.pkg(RS_PASS).text("Unlock")) -> true
                device.hasObject(By.pkg(RS_PASS).text("Generator")) -> false
                else -> null
            }
        }
        if (!locked) {
            click("Generator")
            click("Lock")
        }
        type("Master password", PASSWORD)
        // The web form autofocuses the password; the IME can overlap the submit button.
        if (device.executeShellCommand("dumpsys input_method").contains("mInputShown=true")) {
            device.pressBack()
            waitFor(SHORT) {
                true.takeUnless { device.executeShellCommand("dumpsys input_method").contains("mInputShown=true") }
            }
        }
        click("Unlock")
        find(By.pkg(RS_PASS).text("Items"), ARGON2)
        click("Items")
        find(By.text(TITLE), ARGON2)
    }

    private fun createVault() {
        find(By.text("Create your vault"), ARGON2)
        type("Master password", PASSWORD)
        type("Confirm password", PASSWORD)
        click("Create vault")
        find(By.text("Emergency Kit"), ARGON2)
        click("I saved my Secret Key")
        click("Continue")
    }

    private fun addLogin(title: String = TITLE, otp: String = TOTP_SECRET, username: String = USERNAME) {
        newItem("Login")
        type("Title", title)
        type("Username", username)
        type("Password", ITEM_PASSWORD)
        type("One-time password secret", otp)
        type("Website 1 (primary)", "androidapp://$PACKAGE")
        click("Save")
        find(By.text(username))
    }

    private fun newItem(type: String) {
        click("New item")
        val menu = By.pkg(RS_PASS).clazz("android.view.MenuItem")
        find(By.pkg(RS_PASS).clazz("android.view.MenuItem").text(type))
        val index = device.findObjects(menu).indexOfFirst { it.text == type }
        check(index >= 0)
        device.pressKeyCode(KeyEvent.KEYCODE_MOVE_HOME)
        repeat(index) { device.pressDPadDown() }
        device.pressEnter()
    }

    /** Native unlock activity of rs-pass: master password (no biometric key in this test). */
    private fun unlockInAutofill(waitForResult: Boolean = true) {
        val field = find(By.clazz(EditText::class.java.name).pkg(RS_PASS))
        field.text = PASSWORD
        find(By.text("Unlock").pkg(RS_PASS).clazz("android.widget.Button")).click()
        if (waitForResult) waitForUnlockResult(ARGON2)
    }

    private fun waitForUnlockResult(timeout: Long = SHORT) {
        assertTrue("native unlock did not finish", device.wait(
            Until.gone(By.clazz(EditText::class.java.name).pkg(RS_PASS)), timeout,
        ))
    }

    private fun launchRsPass() {
        shell("am start -n $RS_PASS/.MainActivity")
        device.wait(Until.hasObject(By.pkg(RS_PASS).depth(0)), SHORT)
    }

    /** Input by its hint (web view inputs expose their label as the hint). */
    private fun input(pkg: String, hint: String): UiObject2 = waitFor(SHORT) {
        device.findObjects(By.clazz(EditText::class.java.name).pkg(pkg))
            .firstOrNull { it.hint == hint }
    }

    private fun type(label: String, value: String) {
        // No click: the soft keyboard may cover the field and take the tap as a key.
        val input = input(RS_PASS, label)
        input.text = value
        waitFor(SHORT) { input.text?.takeIf { it.isNotEmpty() } }
    }

    /** Clickable with this text; scrolls the page down until it is on screen. */
    private fun click(name: String) {
        val selector = By.pkg(RS_PASS).text(name)
        val target = device.wait(Until.findObject(selector), APPEAR) ?: waitFor(SHORT) {
            device.findObject(selector) ?: null.also {
                device.swipe(device.displayWidth / 2, device.displayHeight * 3 / 4,
                    device.displayWidth / 2, device.displayHeight / 4, 20)
            }
        }
        target.click()
    }

    private fun find(selector: BySelector, timeout: Long = SHORT): UiObject2 =
        checkNotNull(device.wait(Until.findObject(selector), timeout)) { "not found: $selector" }

    private fun <T> waitFor(timeout: Long, probe: () -> T?): T {
        val end = System.currentTimeMillis() + timeout
        while (System.currentTimeMillis() < end) {
            try {
                probe()?.let { return it }
            } catch (_: StaleObjectException) {
                // Navigation replaced the accessibility tree while reading this candidate.
            }
            Thread.sleep(250)
        }
        error("timed out")
    }

    private fun shell(command: String) {
        device.executeShellCommand(command)
    }

    private companion object {
        const val RS_PASS = "dev.rs_pass.desktop"
        const val DATA = "/data/user/0/$RS_PASS"
        const val PACKAGE = "dev.rs_pass.e2e"
        const val PASSWORD = "correct horse battery staple e2e"
        const val TITLE = "E2E App"
        const val USERNAME = "e2e-user"
        const val ITEM_PASSWORD = "e2e-Secret-42"
        const val TOTP_SECRET = "JBSWY3DPEHPK3PXP"
        const val HOTP_TITLE = "E2E Counter"
        const val HOTP_USERNAME = "counter-user"
        const val HOTP_URI = "otpauth://hotp/E2E?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0"
        const val NEW_USERNAME = "e2e-new"
        const val NEW_PASSWORD = "e2e-New-77"
        const val CHANGED_PASSWORD = "e2e-Changed-9"
        const val SPLIT_USERNAME = "e2e-split"
        const val SPLIT_PASSWORD = "e2e-Split-19"
        const val SHORT = 15_000L
        const val APPEAR = 3_000L
        const val ARGON2 = 90_000L
    }
}
