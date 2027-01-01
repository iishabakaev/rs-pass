//! App commands for tauri-build: the `allow-<name>` permissions of `capabilities/main.json`
//! (`registry/tests.rs` keeps them equal to the registered commands).

use serde_json::Value;

const MAIN: &str = "capabilities/main.json";

fn main() {
    println!("cargo:rerun-if-changed={MAIN}");
    // tauri-build writes gen/android/tauri.settings.gradle only when this is set (check:android,
    // `tauri android`); cargo does not track it on its own.
    println!("cargo:rerun-if-env-changed=TAURI_ANDROID_PROJECT_PATH");
    let manifest = tauri_build::AppManifest::new().commands(app_commands());
    let mut attributes = tauri_build::Attributes::new().app_manifest(manifest);
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        // Tauri's .res targets only binaries. The library test harness also imports
        // TaskDialogIndirect via rfd, so let MSVC embed the same dependency once per executable.
        attributes = attributes
            .windows_attributes(tauri_build::WindowsAttributes::new_without_app_manifest());
        println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg=/MANIFESTDEPENDENCY:type='win32' \
             name='Microsoft.Windows.Common-Controls' version='6.0.0.0' \
             processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'"
        );
    }
    tauri_build::try_build(attributes).expect("tauri build script failed");
}

/// `allow-vault-status` → `vault_status`; plugin permissions carry a prefix (`core:…`).
fn app_commands() -> &'static [&'static str] {
    let text = std::fs::read_to_string(MAIN).expect("read capabilities/main.json");
    let json: Value = serde_json::from_str(&text).expect("parse capabilities/main.json");
    let names: Vec<&'static str> = json["permissions"]
        .as_array()
        .expect("capabilities/main.json: permissions array")
        .iter()
        .filter_map(Value::as_str)
        .filter_map(|p| p.strip_prefix("allow-"))
        .map(|name| &*Box::leak(name.replace('-', "_").into_boxed_str()))
        .collect();
    Box::leak(names.into_boxed_slice())
}
