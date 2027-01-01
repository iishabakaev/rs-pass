fn main() {
    // No webview commands: the shell calls the plugin from Rust only (docs/tech/mobile.md).
    tauri_plugin::Builder::new(&[])
        .android_path("../android-autofill")
        .ios_path("../ios-plugin")
        .build();
}
