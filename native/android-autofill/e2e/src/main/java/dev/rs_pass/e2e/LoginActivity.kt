package dev.rs_pass.e2e

import android.app.Activity
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout

/** Login form as an ordinary app has it: two fields with autofill hints. */
class LoginActivity : Activity() {
    lateinit var username: EditText
    lateinit var password: EditText
    lateinit var code: EditText

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        username = EditText(this).apply {
            hint = "Username"
            setAutofillHints(View.AUTOFILL_HINT_USERNAME)
            inputType = InputType.TYPE_CLASS_TEXT
        }
        password = EditText(this).apply {
            hint = "Password"
            setAutofillHints(View.AUTOFILL_HINT_PASSWORD)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        setContentView(
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                // Edge-to-edge (target 36): keep clear of the status bar.
                setPadding(48, 400, 48, 48)
                addView(username)
                addView(password)
                if (intent.getBooleanExtra("mixed", false)) {
                    code = EditText(this@LoginActivity).apply {
                        hint = "Code"
                        inputType = InputType.TYPE_CLASS_NUMBER
                        setAutofillHints("2faAppOTPCode")
                    }
                    addView(code)
                }
            },
        )
    }
}
