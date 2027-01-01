//! Import and export (`docs/product/import-export.md`). Files are chosen in native
//! dialogs opened from Rust, so the webview never passes file paths. A picked import file is
//! read at once and kept in memory ([`PendingImport`]) until the import runs or the vault locks.

use std::fs::OpenOptions;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};

use rs_pass_crypto::KdfParams;
use rs_pass_diagnostics::Step;
use rs_pass_import_export::{Error as TransferError, Exported, Format, ImportOptions, Warning};
use rs_pass_model::VaultId;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use specta::Type;
use tauri::AppHandle;
use tauri_plugin_dialog::{DialogExt, FilePath};
use zeroize::Zeroizing;

use super::blocking;
use crate::error::{CommandError, CommandResult, ErrorCode, at, command, internal};
use crate::item_view::{now, parse_vault_id};
use crate::state::{PendingImport, Session};

pub(crate) mod exchange;
pub(super) mod picked;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum ImportFormat {
    BitwardenJson,
    BitwardenCsv,
    ChromeCsv,
    FirefoxCsv,
    AppleCsv,
    Keepass,
    OnePassword,
    RsPassCsv,
    RsPassNative,
    /// FIDO Credential Exchange Format JSON.
    Cxf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    /// Encrypted with an export password; opens on any install.
    Native,
    /// Unencrypted; every secret in clear.
    Csv,
    /// FIDO Credential Exchange Format JSON. Unencrypted; every secret and passkey in clear.
    Cxf,
}

/// File chosen for import; the path stays in Rust.
#[derive(Debug, Clone, Serialize, Type)]
pub struct ImportFile {
    pub file_name: String,
    /// `null` when the content matches no known format.
    pub format: Option<ImportFormat>,
}

#[derive(Debug, Serialize, Type)]
/// Entry skipped or changed during import or a lossy (CXF) export. Never holds secret values.
pub struct ImportWarning {
    pub item: String,
    /// `snake_case` reason; the UI translates it.
    pub code: String,
    /// Type name, label, RP ID or reason the message names, if any.
    pub detail: Option<String>,
    /// English text, for codes the UI does not know.
    pub message: String,
}

#[derive(Debug, Serialize, Type)]
pub struct ImportResult {
    pub added: u32,
    pub trashed: u32,
    /// Items left out as duplicates (`import_run_new`; 0 for `import_run`).
    pub skipped: u32,
    /// Passkeys of those duplicates added to the logins they duplicate.
    pub passkeys_added: u32,
    pub warnings: Vec<ImportWarning>,
}

/// [`import_preview`]: what the picked file would add (`docs/product/import-export.md`
/// § Preview). Nothing is written.
#[derive(Debug, Serialize, Type)]
pub struct ImportPreviewResult {
    pub total: u32,
    pub by_kind: Vec<KindCount>,
    pub trashed: u32,
    /// Items already in the vault (or earlier in the file): logins with the same site and
    /// username, items of any type identical to one.
    pub duplicates: Vec<ImportDuplicate>,
    /// Passkeys of the duplicates that skipping them adds to the logins they duplicate.
    pub passkeys_to_add: u32,
    pub warnings: Vec<ImportWarning>,
}

#[derive(Debug, Serialize, Type)]
pub struct KindCount {
    pub kind: crate::item_view::Kind,
    pub count: u32,
}

#[derive(Debug, Serialize, Type)]
pub struct ImportDuplicate {
    pub title: String,
    /// The vault's item it duplicates; `null`: an earlier entry of the same file.
    pub existing_id: Option<String>,
    /// Same type, title and every field; `false`: a login with the same site and username.
    pub identical: bool,
}

/// A file dropped on the main window, ready for import like a picked one (`import_pick`).
#[derive(Debug, Clone, Serialize, Type, tauri_specta::Event)]
pub struct ImportFileDropped(pub ImportFile);

#[derive(Debug, Serialize, Type)]
pub struct ExportResult {
    pub file_name: String,
    pub count: u32,
    /// What the selected format omitted.
    pub warnings: Vec<ImportWarning>,
}

/// Native open dialog; detects the format. `null` if cancelled.
#[tauri::command]
#[specta::specta]
pub async fn import_pick(app: AppHandle) -> CommandResult<Option<ImportFile>> {
    command(Step::Import, async {
        let generation = import_generation(app.clone()).await?;
        let picked = app.dialog().file().blocking_pick_file();
        let handle = app.clone();
        blocking(app, move |s| {
            let Some((file_name, bytes)) = picked::read_picked(&handle, picked)? else {
                return Ok(None);
            };
            let format = rs_pass_import_export::detect(Some(&file_name), &bytes).and_then(to_dto);
            set_picked(s, generation, |p| {
                *p = PendingImport {
                    file: Some(bytes),
                    keyfile: None,
                }
            })?;
            Ok(Some(ImportFile { file_name, format }))
        })
        .await
    })
    .await
}

/// Counts, duplicates and warnings of the picked file against vault `vault` (personal when
/// `null`); changes nothing.
#[tauri::command]
#[specta::specta]
pub async fn import_preview(
    app: AppHandle,
    format: ImportFormat,
    file_password: Option<String>,
    vault: Option<String>,
) -> CommandResult<ImportPreviewResult> {
    command(Step::Import, async {
        let vault = vault.as_deref().map(parse_vault_id).transpose()?;
        let password = file_password
            .filter(|p| !p.is_empty())
            .map(SecretString::from);
        let previewed = blocking(app, move |s| preview(s, vault, format, password.as_ref())).await;
        at(Step::Import, previewed)
    })
    .await
}

/// [`import_run`] without the duplicates [`import_preview`] lists.
#[tauri::command]
#[specta::specta]
pub async fn import_run_new(
    app: AppHandle,
    format: ImportFormat,
    file_password: Option<String>,
    vault: Option<String>,
) -> CommandResult<ImportResult> {
    command(Step::Import, async {
        let vault = vault.as_deref().map(parse_vault_id).transpose()?;
        let password = file_password
            .filter(|p| !p.is_empty())
            .map(SecretString::from);
        let result = blocking(app.clone(), move |s| {
            import_new(s, vault, format, password.as_ref())
        })
        .await;
        crate::commands::items::refresh_providers(&app);
        at(Step::Import, result)
    })
    .await
}

/// One file dropped on the main window: becomes the pending import (as if picked), and the UI
/// is told so it can open the import dialog. Several files or a folder: ignored.
#[cfg(desktop)]
pub fn on_file_drop(app: &AppHandle, paths: &[PathBuf]) {
    use tauri::Manager as _;
    use tauri_specta::Event as _;
    let [path] = paths else {
        return;
    };
    if !path.is_file() {
        return;
    }
    let Ok(bytes) = read(path) else {
        return;
    };
    let file_name = file_name(path);
    let format = rs_pass_import_export::detect(Some(&file_name), &bytes).and_then(to_dto);
    let Some(s) = app.try_state::<Session>() else {
        return;
    };
    if set_pending(&s, |p| {
        *p = PendingImport {
            file: Some(bytes),
            keyfile: None,
        }
    })
    .is_ok()
    {
        let _ = ImportFileDropped(ImportFile { file_name, format }).emit(app);
    }
}

/// Native open dialog for a `KeePass` key file. Returns its name, `null` if cancelled.
#[tauri::command]
#[specta::specta]
pub async fn import_pick_keyfile(app: AppHandle) -> CommandResult<Option<String>> {
    command(Step::Import, async {
        let generation = import_generation(app.clone()).await?;
        let picked = app.dialog().file().blocking_pick_file();
        let handle = app.clone();
        blocking(app, move |s| {
            let Some((name, bytes)) = picked::read_picked(&handle, picked)? else {
                return Ok(None);
            };
            set_picked(s, generation, |p| p.keyfile = Some(bytes))?;
            Ok(Some(name))
        })
        .await
    })
    .await
}

/// Imports the picked file into vault `vault` (personal when `null`): all items or none.
#[tauri::command]
#[specta::specta]
pub async fn import_run(
    app: AppHandle,
    format: ImportFormat,
    file_password: Option<String>,
    vault: Option<String>,
) -> CommandResult<ImportResult> {
    command(Step::Import, async {
        let vault = vault.as_deref().map(parse_vault_id).transpose()?;
        let password = file_password
            .filter(|p| !p.is_empty())
            .map(SecretString::from);
        let result = blocking(app.clone(), move |s| {
            import(s, vault, format, password.as_ref())
        })
        .await;
        crate::commands::items::refresh_providers(&app);
        at(Step::Import, result)
    })
    .await
}

/// Master password check, native save dialog, then writes all items outside trash of vault
/// `vault` (personal when `null`). `null` if cancelled.
#[tauri::command]
#[specta::specta]
pub async fn export_run(
    app: AppHandle,
    format: ExportFormat,
    master_password: String,
    file_password: Option<String>,
    vault: Option<String>,
) -> CommandResult<Option<ExportResult>> {
    command(Step::Export, async {
        let vault = vault.as_deref().map(parse_vault_id).transpose()?;
        let master = SecretString::from(master_password);
        at(
            Step::Export,
            blocking(app.clone(), move |s| s.verify_password(&master)).await,
        )?;
        let password = file_password
            .filter(|p| !p.is_empty())
            .map(SecretString::from);
        if format == ExportFormat::Native && password.is_none() {
            return Err(ErrorCode::PasswordRequired.into());
        }
        let (name, extension) = match format {
            ExportFormat::Native => ("rs-pass-export.rspx", "rspx"),
            ExportFormat::Csv => ("rs-pass-export.csv", "csv"),
            ExportFormat::Cxf => ("rs-pass-export.cxf.json", "json"),
        };
        let picked = app
            .dialog()
            .file()
            .set_file_name(name)
            .add_filter(name, &[extension])
            .blocking_save_file();
        let exported = blocking(app, move |s| {
            let Some(path) = local_path(picked)? else {
                return Ok(None);
            };
            export(s, vault, &path, format, password.as_ref()).map(Some)
        })
        .await;
        at(Step::Export, exported)
    })
    .await
}

/// [`import_preview`] of the pending file.
pub(crate) fn preview(
    s: &Session,
    vault: Option<VaultId>,
    format: ImportFormat,
    password: Option<&SecretString>,
) -> CommandResult<ImportPreviewResult> {
    let (bytes, keyfile) = pending_bytes(s)?;
    in_vault(s, vault, |v| {
        let keyfile = keyfile.as_ref().map(|k| k.as_slice());
        let imported = parse(v, format, &bytes, keyfile, password)?;
        let preview = v.import_preview(&imported.items)?;
        Ok(ImportPreviewResult {
            total: count(preview.total),
            by_kind: preview
                .by_type
                .into_iter()
                .map(|(kind, n)| KindCount {
                    kind: kind.into(),
                    count: count(n),
                })
                .collect(),
            trashed: count(preview.trashed),
            passkeys_to_add: count(preview.duplicates.iter().map(|d| d.passkeys).sum()),
            duplicates: preview
                .duplicates
                .into_iter()
                .map(|d| ImportDuplicate {
                    title: d.title,
                    existing_id: d.existing.map(|id| id.to_string()),
                    identical: d.reason == rs_pass_vault::DuplicateReason::Identical,
                })
                .collect(),
            warnings: to_dto_warnings(imported.warnings),
        })
    })
}

/// [`import_run_new`]: the pending file without duplicates, whose new passkeys go to the
/// logins they duplicate.
pub(crate) fn import_new(
    s: &Session,
    vault: Option<VaultId>,
    format: ImportFormat,
    password: Option<&SecretString>,
) -> CommandResult<ImportResult> {
    let (bytes, keyfile) = pending_bytes(s)?;
    let result = in_vault(s, vault, |v| {
        let keyfile = keyfile.as_ref().map(|k| k.as_slice());
        let imported = parse(v, format, &bytes, keyfile, password)?;
        let warnings = to_dto_warnings(imported.warnings);
        let (report, skipped) = v.import_new(imported.items)?;
        Ok(ImportResult {
            added: count(report.added),
            trashed: count(report.trashed),
            skipped: count(skipped),
            passkeys_added: count(report.passkeys_added),
            warnings,
        })
    })?;
    *s.pending_import() = PendingImport::default();
    Ok(result)
}

pub(crate) fn import(
    s: &Session,
    vault: Option<VaultId>,
    format: ImportFormat,
    password: Option<&SecretString>,
) -> CommandResult<ImportResult> {
    let (bytes, keyfile) = pending_bytes(s)?;
    let result = in_vault(s, vault, |v| {
        let options = ImportOptions {
            vault_id: v.id(),
            now: now(),
            password,
            keyfile: keyfile.as_ref().map(|k| k.as_slice()),
        };
        let imported = rs_pass_import_export::import(from_dto(format), &bytes, &options)
            .map_err(transfer_error)?;
        let warnings = to_dto_warnings(imported.warnings);
        let report = v.import(imported.items)?;
        Ok(ImportResult {
            added: count(report.added),
            trashed: count(report.trashed),
            skipped: 0,
            passkeys_added: 0,
            warnings,
        })
    })?;
    *s.pending_import() = PendingImport::default();
    Ok(result)
}

pub(crate) fn export(
    s: &Session,
    vault: Option<VaultId>,
    path: &Path,
    format: ExportFormat,
    password: Option<&SecretString>,
) -> CommandResult<ExportResult> {
    let (exported, items) = in_vault(s, vault, |v| {
        let items = v.export().collect::<Result<Vec<_>, _>>()?;
        let exported = match (format, password) {
            (ExportFormat::Csv, _) => {
                rs_pass_import_export::export_csv_with_warnings(&items).map_err(transfer_error)?
            }
            (ExportFormat::Cxf, _) => {
                rs_pass_import_export::export_cxf(&items, now()).map_err(transfer_error)?
            }
            (ExportFormat::Native, Some(password)) => Exported {
                bytes: Zeroizing::new(
                    rs_pass_import_export::export_native(&items, password, &KdfParams::V1, now())
                        .map_err(transfer_error)?,
                ),
                warnings: Vec::new(),
            },
            (ExportFormat::Native, None) => return Err(ErrorCode::PasswordRequired.into()),
        };
        Ok((exported, items.len()))
    })?;
    write_new(path, &exported.bytes)?;
    Ok(ExportResult {
        file_name: file_name(path),
        count: count(items),
        warnings: to_dto_warnings(exported.warnings),
    })
}

/// Secret-bearing output: owner-only, never replaces an existing file.
pub(super) fn write_new(path: &Path, bytes: &[u8]) -> CommandResult<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).map_err(|e| match e.kind() {
        ErrorKind::AlreadyExists => CommandError::caused(ErrorCode::FileExists, &e),
        _ => internal(&e),
    })?;
    file.write_all(bytes).map_err(|e| internal(&e))
}

fn local_path(picked: Option<FilePath>) -> CommandResult<Option<PathBuf>> {
    picked
        .map(FilePath::into_path)
        .transpose()
        .map_err(|e| internal(&e))
}

async fn import_generation(app: AppHandle) -> CommandResult<u64> {
    blocking(app, |s| s.with_account(|_| Ok(s.generation()))).await
}

/// A lock or another unlock invalidates a native picker result, even if currently unlocked.
fn set_picked(
    s: &Session,
    generation: u64,
    f: impl FnOnce(&mut PendingImport),
) -> CommandResult<()> {
    s.with_account(|_| {
        if s.generation() != generation {
            return Err(ErrorCode::Locked.into());
        }
        f(&mut s.pending_import());
        Ok(())
    })
}

/// Changes the pending import only while unlocked: [`Session::lock`] clears it, so a file
/// picked while the vault locked (app in the background) is not kept.
fn set_pending(s: &Session, f: impl FnOnce(&mut PendingImport)) -> CommandResult<()> {
    s.with_account(|_| {
        f(&mut s.pending_import());
        Ok(())
    })
}

fn read(path: &Path) -> CommandResult<Zeroizing<Vec<u8>>> {
    std::fs::read(path)
        .map(Zeroizing::new)
        .map_err(|e| internal(&e))
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
}

fn to_dto_warnings(warnings: Vec<Warning>) -> Vec<ImportWarning> {
    warnings
        .into_iter()
        .map(|w| ImportWarning {
            item: w.item,
            code: w.kind.code().to_owned(),
            detail: w.kind.detail().map(str::to_owned),
            message: w.kind.to_string(),
        })
        .collect()
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "called as `map_err(transfer_error)`"
)]
fn transfer_error(error: TransferError) -> CommandError {
    let code = match error {
        TransferError::PasswordRequired(_) => ErrorCode::PasswordRequired,
        TransferError::WrongPassword => ErrorCode::WrongPassword,
        TransferError::KdfLimit(_) => ErrorCode::KdfLimit,
        TransferError::Parse { .. } | TransferError::Unsupported { .. } => {
            ErrorCode::UnsupportedFile
        }
        ref other => return internal(other),
    };
    CommandError::caused(code, &error)
}

fn to_dto(format: Format) -> Option<ImportFormat> {
    Some(match format {
        Format::BitwardenJson => ImportFormat::BitwardenJson,
        Format::BitwardenCsv => ImportFormat::BitwardenCsv,
        Format::ChromeCsv => ImportFormat::ChromeCsv,
        Format::FirefoxCsv => ImportFormat::FirefoxCsv,
        Format::AppleCsv => ImportFormat::AppleCsv,
        Format::KeePass => ImportFormat::Keepass,
        Format::OnePassword => ImportFormat::OnePassword,
        Format::RsPassCsv => ImportFormat::RsPassCsv,
        Format::RsPassNative => ImportFormat::RsPassNative,
        Format::Cxf => ImportFormat::Cxf,
        _ => return None,
    })
}

const fn from_dto(format: ImportFormat) -> Format {
    match format {
        ImportFormat::BitwardenJson => Format::BitwardenJson,
        ImportFormat::BitwardenCsv => Format::BitwardenCsv,
        ImportFormat::ChromeCsv => Format::ChromeCsv,
        ImportFormat::FirefoxCsv => Format::FirefoxCsv,
        ImportFormat::AppleCsv => Format::AppleCsv,
        ImportFormat::Keepass => Format::KeePass,
        ImportFormat::OnePassword => Format::OnePassword,
        ImportFormat::RsPassCsv => Format::RsPassCsv,
        ImportFormat::RsPassNative => Format::RsPassNative,
        ImportFormat::Cxf => Format::Cxf,
    }
}

/// The pending import's file and key file.
type FileBytes = Zeroizing<Vec<u8>>;

fn pending_bytes(s: &Session) -> CommandResult<(FileBytes, Option<FileBytes>)> {
    let pending = s.pending_import();
    let file = pending.file.clone().ok_or(ErrorCode::NotFound)?;
    Ok((file, pending.keyfile.clone()))
}

fn parse(
    v: &rs_pass_vault::Vault,
    format: ImportFormat,
    bytes: &[u8],
    keyfile: Option<&[u8]>,
    password: Option<&SecretString>,
) -> CommandResult<rs_pass_import_export::Imported> {
    let options = ImportOptions {
        vault_id: v.id(),
        now: now(),
        password,
        keyfile,
    };
    rs_pass_import_export::import(from_dto(format), bytes, &options).map_err(transfer_error)
}

fn in_vault<T>(
    s: &Session,
    vault: Option<VaultId>,
    f: impl FnOnce(&mut rs_pass_vault::Vault) -> CommandResult<T>,
) -> CommandResult<T> {
    match vault {
        Some(id) => s.with_vault_id(id, f),
        None => s.with_vault(f),
    }
}

#[cfg(test)]
mod tests;
