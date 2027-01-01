package dev.rs_pass.e2e

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.autofill.AutofillManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout

/** App login spanning two activities in the same Android task. */
class SplitLoginActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val passwordStep = intent.getBooleanExtra(PASSWORD_STEP, false)
        val field = EditText(this).apply {
            hint = if (passwordStep) "Split password" else "Split username"
            setAutofillHints(if (passwordStep) View.AUTOFILL_HINT_PASSWORD else View.AUTOFILL_HINT_USERNAME)
            inputType = if (passwordStep) InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
                else InputType.TYPE_CLASS_TEXT
        }
        val submit = Button(this).apply {
            isAllCaps = false
            text = if (passwordStep) "Sign in" else "Next"
            setOnClickListener {
                getSystemService(AutofillManager::class.java).commit()
                if (passwordStep) {
                    finish()
                } else {
                    startActivity(Intent(this@SplitLoginActivity, SplitLoginActivity::class.java)
                        .putExtra(PASSWORD_STEP, true))
                }
            }
        }
        setContentView(LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 400, 48, 48)
            isFocusableInTouchMode = true
            addView(field)
            addView(submit, LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply {
                topMargin = 120
            })
            requestFocus()
        })
    }

    private companion object {
        const val PASSWORD_STEP = "password_step"
    }
}
