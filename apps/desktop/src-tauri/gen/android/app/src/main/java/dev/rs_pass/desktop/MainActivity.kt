package dev.rs_pass.desktop

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.enableEdgeToEdge
import dev.rs_pass.autofill.NativeTls

class MainActivity : TauriActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    // No screenshots, screen recording or recent-apps preview (docs/product/mobile.md § Security).
    window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
    super.onCreate(savedInstanceState)
    // The app library is loaded by now; TLS roots before any sync request.
    NativeTls.init(applicationContext)
  }
}
