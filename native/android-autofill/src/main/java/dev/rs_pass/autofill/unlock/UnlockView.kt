package dev.rs_pass.autofill.unlock

import android.content.Context
import android.text.InputType
import android.view.View
import android.view.inputmethod.EditorInfo
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import dev.rs_pass.autofill.R

/** Master password form of the unlock activity; excluded from autofill (our own fields). */
class UnlockView(context: Context, title: Int) : LinearLayout(context) {
    val password = EditText(context)
    val unlock = Button(context)
    val biometrics = Button(context)
    private val error = TextView(context)
    private val progress = ProgressBar(context)

    init {
        orientation = VERTICAL
        importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        val pad = (24 * resources.displayMetrics.density).toInt()
        setPadding(pad, pad, pad, pad)
        addView(TextView(context).apply {
            setText(title)
            textSize = 20f
        })
        password.apply {
            setHint(R.string.master_password)
            contentDescription = context.getString(R.string.master_password)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            imeOptions = EditorInfo.IME_ACTION_DONE
            isSingleLine = true
        }
        addView(password, LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT))
        error.visibility = GONE
        error.setTextColor(0xFFB3261E.toInt())
        addView(error)
        progress.visibility = GONE
        addView(progress)
        unlock.setText(R.string.unlock)
        unlock.isAllCaps = false
        addView(unlock)
        biometrics.setText(R.string.use_biometrics)
        biometrics.isAllCaps = false
        biometrics.visibility = GONE
        addView(biometrics)
    }

    fun busy(on: Boolean) {
        progress.visibility = if (on) VISIBLE else GONE
        unlock.isEnabled = !on
        password.isEnabled = !on
        biometrics.isEnabled = !on
    }

    fun showError(message: Int?, code: String? = null) {
        error.visibility = if (message == null) GONE else VISIBLE
        if (message != null) {
            val text = context.getString(message)
            error.text = if (code == null) text else "$text\n$code"
        }
    }
}
