package dev.rs_pass.e2e

import android.app.Activity
import android.os.Bundle
import android.text.InputType
import android.widget.EditText
import android.widget.LinearLayout

/** Second-factor screen: one code field with the SMS OTP autofill hint. */
class CodeActivity : Activity() {
    lateinit var code: EditText

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        code = EditText(this).apply {
            hint = "Code"
            // androidx.autofill HintConstants.AUTOFILL_HINT_SMS_OTP
            setAutofillHints("smsOTPCode")
            inputType = InputType.TYPE_CLASS_NUMBER
        }
        setContentView(
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(48, 400, 48, 48)
                addView(code)
            },
        )
    }
}
