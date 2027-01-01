//! Reviewed diagnostic text and native save/share dialogs (`docs/product/diagnostics.md`).

use std::collections::BTreeMap;
#[cfg(desktop)]
use std::fs::OpenOptions;
#[cfg(desktop)]
use std::io::{ErrorKind, Write as _};

use rs_pass_diagnostics::{Report, Step};
use rs_pass_model::ItemType;
use rs_pass_vault::Scope;
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;
#[cfg(desktop)]
use tauri_plugin_dialog::{DialogExt as _, FilePath};

use crate::commands::blocking;
#[cfg(desktop)]
use crate::error::CommandError;
use crate::error::{CommandResult, ErrorCode, command, internal};
use crate::prefs::PairedExtension;
use crate::state::Session;

#[derive(Debug, Serialize, Type)]
pub struct DiagnosticReport {
    pub version: String,
    pub text: String,
}

#[tauri::command]
#[specta::specta]
pub async fn settings_diagnostic_report(app: AppHandle) -> CommandResult<DiagnosticReport> {
    command(Step::Debug, async {
        blocking(app, |s| Ok(report(s))).await
    })
    .await
}

/// Saves the text already reviewed in the UI; no filesystem path crosses IPC.
#[tauri::command]
#[specta::specta]
pub async fn settings_diagnostic_save(app: AppHandle, report: String) -> CommandResult<bool> {
    command(Step::Debug, async {
        tauri::async_runtime::spawn_blocking(move || {
            #[cfg(mobile)]
            {
                use rs_pass_tauri_plugin::MobileExt as _;
                app.rs_pass()
                    .diagnostic_share(&report, false)
                    .map_err(|e| internal(&e))?;
                // Presenting the share sheet cannot confirm a local save; retain the preview.
                Ok(false)
            }
            #[cfg(desktop)]
            {
                let picked = app
                    .dialog()
                    .file()
                    .set_file_name("rs-pass-diagnostic-report.txt")
                    .add_filter("Diagnostic report", &["txt"])
                    .blocking_save_file();
                save(picked, &report, false)
            }
        })
        .await
        .map_err(|e| internal(&e))?
    })
    .await
}

/// Archives only the reviewed text for a native save dialog or mobile share sheet.
#[tauri::command]
#[specta::specta]
pub async fn settings_diagnostic_archive(app: AppHandle, report: String) -> CommandResult<bool> {
    command(Step::Debug, async {
        tauri::async_runtime::spawn_blocking(move || {
            #[cfg(mobile)]
            {
                use rs_pass_tauri_plugin::MobileExt as _;
                app.rs_pass()
                    .diagnostic_share(&report, true)
                    .map_err(|e| internal(&e))?;
                Ok(false)
            }
            #[cfg(desktop)]
            {
                let picked = app
                    .dialog()
                    .file()
                    .set_file_name("rs-pass-diagnostics.zip")
                    .add_filter("Diagnostic archive", &["zip"])
                    .blocking_save_file();
                save(picked, &report, true)
            }
        })
        .await
        .map_err(|e| internal(&e))?
    })
    .await
}

fn report(s: &Session) -> DiagnosticReport {
    let mut features = features(s);
    let items = match counts(s) {
        Ok((items, sync)) => {
            features.push(("sync".into(), sync));
            Ok(items)
        }
        Err(error) => {
            let reason = if error.code == ErrorCode::Locked {
                "locked"
            } else {
                "unavailable"
            };
            features.push(("sync".into(), reason.into()));
            Err(reason.into())
        }
    };
    let version = env!("CARGO_PKG_VERSION").to_owned();
    let mut text = Report {
        app: format!(
            "rs-pass {} {version}",
            if cfg!(mobile) { "mobile" } else { "desktop" }
        ),
        features,
        vaults: rs_pass_vault::vaults_in(&s.data_dir).map_or(0, |files| files.len()),
        items,
    }
    .render(&rs_pass_diagnostics::logs::dir(&s.data_dir));
    text.push('\n');
    text.push_str(
        &s.extension_diagnostics
            .render(&s.prefs.get().extension_origins),
    );
    text.push_str(&rs_pass_diagnostics::autofill::render(&s.data_dir));
    DiagnosticReport { version, text }
}

fn features(s: &Session) -> Vec<(String, String)> {
    let settings = super::current(s);
    let prefs = s.prefs.get();
    vec![
        (
            "data dir override".into(),
            yes(std::env::var_os("RS_PASS_DATA_DIR").is_some()),
        ),
        ("unlock session".into(), yes(s.is_unlocked())),
        (
            "auto-lock minutes".into(),
            settings.auto_lock_minutes.to_string(),
        ),
        (
            "clipboard clear seconds".into(),
            settings.clipboard_clear_seconds.to_string(),
        ),
        (
            "background lock seconds".into(),
            settings.background_lock_seconds.to_string(),
        ),
        ("default URL rule".into(), settings.default_url_rule),
        ("breach check".into(), yes(settings.breach_check_enabled)),
        (
            "suggest while locked".into(),
            yes(!prefs.suggest_locked_off),
        ),
        ("website icons".into(), yes(settings.favicons_enabled)),
        ("SSH agent".into(), yes(prefs.ssh_agent_enabled)),
        (
            "biometric unlock".into(),
            yes(crate::commands::biometric::status(s).enabled),
        ),
        (
            "extension paired".into(),
            yes(prefs
                .extension_origins
                .iter()
                .any(PairedExtension::is_valid)),
        ),
    ]
}

fn counts(s: &Session) -> CommandResult<(Vec<(String, usize)>, String)> {
    s.with_account(|account| {
        let mut counts = BTreeMap::new();
        let mut transports = [false; 3];
        for vault in account.vaults() {
            for tier in vault.tiers(Scope::Active) {
                *counts.entry(kind_name(tier.item_type)).or_insert(0) += 1;
            }
            transports[0] |= vault.sync_folder()?.is_some();
            transports[1] |= vault.sync_server()?.is_some();
            transports[2] |= vault.sync_p2p()?.is_some();
        }
        let sync: Vec<_> = transports
            .into_iter()
            .zip(["folder", "server", "direct"])
            .filter_map(|(on, kind)| on.then_some(kind))
            .collect();
        let items = counts
            .into_iter()
            .map(|(kind, n)| (kind.to_owned(), n))
            .collect();
        Ok((
            items,
            if sync.is_empty() {
                "off".into()
            } else {
                sync.join(", ")
            },
        ))
    })
}

fn kind_name(kind: ItemType) -> &'static str {
    match kind {
        ItemType::Login => "login",
        ItemType::Note => "note",
        ItemType::Card => "card",
        ItemType::Identity => "identity",
        ItemType::Totp => "totp",
        ItemType::SshKey => "ssh_key",
        ItemType::AgeKey => "age_key",
        ItemType::OpenbaoCredential => "openbao_credential",
        ItemType::BankAccount => "bank_account",
        ItemType::SoftwareLicense => "software_license",
        ItemType::CryptoWallet => "crypto_wallet",
        ItemType::Wifi => "wifi",
        ItemType::IdDocument => "id_document",
        ItemType::ApiCredential => "api_credential",
    }
}

fn yes(on: bool) -> String {
    if on { "yes" } else { "no" }.to_owned()
}

#[cfg(desktop)]
fn save(picked: Option<FilePath>, report: &str, archive: bool) -> CommandResult<bool> {
    let Some(path) = picked
        .map(FilePath::into_path)
        .transpose()
        .map_err(|e| internal(&e))?
    else {
        return Ok(false);
    };
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).map_err(|e| match e.kind() {
        ErrorKind::AlreadyExists => CommandError::caused(ErrorCode::FileExists, &e),
        _ => internal(&e),
    })?;
    if archive {
        rs_pass_diagnostics::archive::write(file, report).map_err(|e| internal(&e))?;
    } else {
        file.write_all(report.as_bytes())
            .map_err(|e| internal(&e))?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests;
