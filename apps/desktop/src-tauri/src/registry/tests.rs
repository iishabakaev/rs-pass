//! Bindings export and command allow-lists.

use std::path::Path;

use specta_typescript::Typescript;

const BINDINGS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../ui/src/lib/bindings.ts"
);

#[test]
#[ignore = "writes the source file; run mise run bindings:generate"]
fn export_typescript_bindings() {
    export_bindings(Path::new(BINDINGS));
}

fn export_bindings(path: &Path) {
    super::specta_builder()
        .export(Typescript::default(), path)
        .expect("export bindings");
    let generated = std::fs::read_to_string(path).expect("read generated bindings");
    // Specta leaves spaces on some union lines. Splitting on LF retains the final newline.
    let normalized = generated
        .split('\n')
        .map(|line| line.trim_end_matches([' ', '\t']))
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(path, normalized).expect("normalize generated bindings");
}

#[test]
fn typescript_bindings_match_registry() {
    let scratch = tempfile::tempdir().expect("temporary bindings directory");
    let generated = scratch.path().join("bindings.ts");
    export_bindings(&generated);
    let actual = std::fs::read_to_string(BINDINGS).expect("read checked-in bindings");
    let expected = std::fs::read_to_string(generated).expect("read generated bindings");
    assert!(
        actual.replace("\r\n", "\n") == expected.replace("\r\n", "\n"),
        "bindings are stale: run mise run bindings:generate"
    );
}

/// Commands absent from `capabilities/mobile.json` (`docs/product/mobile.md` § Not on mobile).
const DESKTOP_ONLY: &[&str] = &[
    "secrets_transform",
    "vault_backup",
    "vault_restore",
    "vault_restore_status",
    "vault_audit_export",
    "hardware_key_status",
    "hardware_key_enroll",
    "hardware_key_remove",
    "hardware_key_unlock",
    "extension_settings",
    "extension_install",
    "extension_unpair",
    "extension_folder",
    "extension_firefox_package",
    "extension_show_folder",
    "ssh_agent_status",
    "ssh_agent_set_enabled",
    "ssh_agent_set_verification",
    "agents_settings",
    "agents_set",
    "agents_log",
    "agents_log_clear",
    "export_run",
    "item_icons",
    "quick_hide",
    "quick_is_presented",
    "quick_open_main",
    "quick_shortcut",
    "quick_set_shortcut",
    "quick_detail",
];

/// The Quick Access window gets a subset of the main window's app commands.
#[test]
fn quick_window_permissions_are_main_window_commands() {
    let main = include_str!("../../capabilities/main.json");
    let quick = include_str!("../../capabilities/quick.json");
    for permission in quick.split('"').filter(|p| p.starts_with("allow-")) {
        assert!(
            main.contains(&format!("\"{permission}\"")),
            "{permission} of quick.json is not an app command"
        );
    }
}

/// A command missing from `capabilities/main.json` is denied at runtime (`build.rs` reads its
/// app command list from there); a permission without a command is stale.
#[test]
fn every_command_is_allowed() {
    let bindings = include_str!("../../../../../ui/src/lib/bindings.ts");
    let capability = include_str!("../../capabilities/main.json");
    let mobile = include_str!("../../capabilities/mobile.json");
    let commands: Vec<&str> = bindings
        .split("__TAURI_INVOKE<")
        .skip(1)
        .filter_map(|s| s.split_once("(\"")?.1.split('"').next())
        .collect();
    assert!(
        commands.contains(&"vault_status"),
        "no commands in bindings.ts"
    );
    for name in &commands {
        let permission = format!("\"allow-{}\"", name.replace('_', "-"));
        assert!(
            capability.contains(&permission),
            "{permission} not in capabilities"
        );
        assert!(
            mobile.contains(&permission) != DESKTOP_ONLY.contains(name),
            "{name}: add it to capabilities/mobile.json or to DESKTOP_ONLY"
        );
    }
    for permission in capability.split('"').filter(|p| p.starts_with("allow-")) {
        let name = permission.trim_start_matches("allow-").replace('-', "_");
        assert!(
            commands.contains(&name.as_str()),
            "{permission} in capabilities/main.json has no command"
        );
    }
}
