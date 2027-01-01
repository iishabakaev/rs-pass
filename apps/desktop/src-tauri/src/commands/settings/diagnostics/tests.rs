use rs_pass_model::VaultId;
use rs_pass_vault::{UnlockPolicy, Vault};
use secrecy::{ExposeSecret as _, SecretString};
use tauri_plugin_dialog::FilePath;

use crate::commands::tests::{PASSWORD, login, session};
use crate::commands::{items, vaults};
use crate::error::{CommandResult, ErrorCode};
use crate::item_view::{FieldValue, parse_id, parse_vault_id};
use crate::prefs::PairedExtension;
use crate::state::{Account, Session};

const TITLE: &str = "Private diagnostic fixture";
const ITEM_PASSWORD: &str = "report-password-cobalt";
const USERNAME: &str = "report-user-cobalt";
const HOST: &str = "report.cobalt.example";
const VAULT_NAME: &str = "Private cobalt vault";
const PAIR_TOKEN: &str = "private-pair-token-cobalt";

fn fixture(dir: &tempfile::TempDir) -> CommandResult<(Session, String)> {
    let s = session(dir);
    let (vault, kit) = Vault::create_for_tests(&s.vault_path, &SecretString::from(PASSWORD))?;
    let secret_key = kit.secret_key.to_text().expose_secret().to_owned();
    let id = vault.id();
    s.open(Account::new(vault));
    let sibling = vaults::add(&s, VAULT_NAME)?;
    let mut item = login(Some(ITEM_PASSWORD));
    item.title = TITLE.into();
    item.fields
        .insert("username".into(), FieldValue::Text(USERNAME.into()));
    item.fields.insert(
        "urls".into(),
        FieldValue::List(vec![format!("https://{HOST}/login")]),
    );
    items::create(&s, &item)?;
    items::create_in(&s, &item, Some(&sibling.id))?;
    let trash = parse_id(&items::create(&s, &item)?)?;
    s.with_vault(|v| Ok(v.trash(trash)?))?;
    let sibling = parse_vault_id(&sibling.id)?;
    s.with_vault_id(sibling, |v| {
        Ok(v.sync_attach(&dir.path().join("private-cobalt-folder"))?)
    })?;
    safe_preferences(&s, id)?;
    let snapshot = serde_json::from_value(serde_json::json!({"version":"1.2.3", "entries":[{
        "at":1_800_000_000_000_u64, "event":"request_failed", "method":"fill", "code":"timeout"
    }]}))
    .expect("snapshot");
    s.extension_diagnostics
        .push(PAIR_TOKEN.into(), rs_pass_bridge::Browser::Chrome, snapshot)
        .expect("valid snapshot");
    Ok((s, secret_key))
}

fn safe_preferences(s: &Session, id: VaultId) -> CommandResult<()> {
    super::super::save(
        s,
        &super::super::Settings {
            auto_lock_minutes: 7,
            clipboard_clear_seconds: 17,
            background_lock_seconds: 31,
            default_url_rule: "host".into(),
            breach_check_enabled: true,
            favicons_enabled: true,
        },
    )?;
    s.prefs.update(|p| {
        p.ssh_agent_enabled = true;
        p.extension_origins.push(PairedExtension {
            origin: format!("chrome-extension://{HOST}"),
            browser: "Private cobalt browser".into(),
            paired_at: 1,
            token_hash: PAIR_TOKEN.into(),
        });
    })?;
    UnlockPolicy::new(&s.data_dir).update(|policy| policy.turn_on(id, 1))?;
    Ok(())
}

#[test]
fn report_counts_the_account_and_excludes_secrets_names_and_paths() -> CommandResult<()> {
    let dir = tempfile::Builder::new()
        .prefix("private-cobalt")
        .tempdir()
        .expect("tempdir");
    let (s, secret_key) = fixture(&dir)?;
    let logs = rs_pass_diagnostics::logs::dir(&s.data_dir);
    std::fs::create_dir_all(&logs).expect("logs");
    std::fs::write(logs.join("rs-pass-app.test.log"), "safe diagnostic event\n").expect("log");
    rs_pass_diagnostics::autofill::record(&s.data_dir, "IOS", "KEYCHAIN", "OS", Some(-34018));
    let report = super::report(&s);
    assert_eq!(report.version, env!("CARGO_PKG_VERSION"));
    for expected in [
        "vault files: 2",
        "items: login 2",
        "sync: folder",
        "auto-lock minutes: 7",
        "clipboard clear seconds: 17",
        "background lock seconds: 31",
        "default URL rule: host",
        "breach check: yes",
        "suggest while locked: yes",
        "website icons: yes",
        "SSH agent: yes",
        "biometric unlock: yes",
        "extension paired: yes",
        "safe diagnostic event",
        "IOS KEYCHAIN OS -34018",
        "extension 1 (chrome, version 1.2.3)",
        "\"event\":\"request_failed\"",
    ] {
        assert!(
            report.text.contains(expected),
            "missing {expected}: {}",
            report.text
        );
    }
    let bare_key = secret_key.replace('-', "");
    for forbidden in [
        PASSWORD,
        ITEM_PASSWORD,
        TITLE,
        USERNAME,
        HOST,
        VAULT_NAME,
        PAIR_TOKEN,
        secret_key.as_str(),
        bare_key.as_str(),
        "Private cobalt browser",
        "private-cobalt",
        dir.path().to_str().expect("utf-8 path"),
    ] {
        assert!(
            !report.text.contains(forbidden),
            "report contains {forbidden}"
        );
    }
    s.lock();
    let locked = super::report(&s).text;
    assert!(locked.contains("items: not counted (locked)"), "{locked}");
    assert!(
        locked.contains("sync: locked") && locked.contains("unlock session: no"),
        "{locked}"
    );
    assert!(locked.contains("safe diagnostic event"), "{locked}");
    assert!(locked.contains("IOS KEYCHAIN OS -34018"), "{locked}");
    assert!(locked.contains("\"method\":\"fill\""), "{locked}");
    Ok(())
}

#[test]
fn saving_keeps_reviewed_text_private_and_never_overwrites() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("report.txt");
    let reviewed = "reviewed diagnostic report\n";
    assert!(!super::save(None, reviewed, false)?);
    assert!(!file.exists());
    assert!(super::save(
        Some(FilePath::Path(file.clone())),
        reviewed,
        false
    )?);
    assert_eq!(std::fs::read_to_string(&file).expect("report"), reviewed);
    let error = super::save(Some(FilePath::Path(file.clone())), "replacement", false).unwrap_err();
    assert_eq!(error.code, ErrorCode::FileExists);
    assert_eq!(std::fs::read_to_string(&file).expect("report"), reviewed);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&file)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    Ok(())
}

#[test]
fn archive_keeps_the_reviewed_snapshot_after_logs_and_session_change() -> CommandResult<()> {
    use std::io::Read as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let (s, _) = fixture(&dir)?;
    let logs = rs_pass_diagnostics::logs::dir(&s.data_dir);
    std::fs::create_dir_all(&logs).expect("logs");
    let log = logs.join("rs-pass-app.test.log");
    std::fs::write(&log, "reviewed event\n").expect("log");
    let reviewed = super::report(&s).text;
    assert!(reviewed.contains("reviewed event"));
    assert!(reviewed.contains("\"method\":\"fill\""));
    std::fs::write(log, "later event excluded from archive\n").expect("new log");
    s.lock();
    let path = dir.path().join("diagnostics.zip");
    assert!(!super::save(None, &reviewed, true)?);
    assert!(!path.exists());
    assert!(super::save(
        Some(FilePath::Path(path.clone())),
        &reviewed,
        true
    )?);
    let original = std::fs::read(&path).expect("archive bytes");
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(&original)).expect("ZIP");
    assert_eq!(archive.len(), 1);
    let mut text = String::new();
    archive
        .by_name("report.txt")
        .expect("report entry")
        .read_to_string(&mut text)
        .expect("report text");
    assert_eq!(text, reviewed);
    let error = super::save(Some(FilePath::Path(path.clone())), "replacement", true).unwrap_err();
    assert_eq!(error.code, ErrorCode::FileExists);
    assert_eq!(std::fs::read(&path).expect("unchanged archive"), original);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    Ok(())
}
