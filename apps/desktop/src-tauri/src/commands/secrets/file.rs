use std::fs::File;
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};

use rs_pass_crypto::UserPublicKey;
use rs_pass_devsecrets::{Format, Recipients};
use rs_pass_model::VaultId;
use secrecy::SecretString;
use tauri::AppHandle;
use tauri_plugin_dialog::{DialogExt as _, FilePath};
use zeroize::Zeroizing;

use super::ring::VaultRing;
use super::{SecretFileAction, SecretFileFormat, SecretFileOptions};
use crate::error::{CommandError, CommandResult, ErrorCode, internal};
use crate::state::Session;

const MAX_BYTES: u64 = 16 * 1024 * 1024;

mod editing;
mod execution;
#[cfg(unix)]
mod fifo;
mod replacement;
mod roster;
mod rotation;
#[cfg(any(unix, windows))]
mod temporary;

struct Transform {
    format: Option<SecretFileFormat>,
    action: SecretFileAction,
    users: Vec<UserPublicKey>,
    resolve: bool,
    cross_vault: bool,
    password_file: Option<PathBuf>,
    editor: Option<editing::Editor>,
    command: Option<editing::Editor>,
}

impl Transform {
    fn parse(options: &SecretFileOptions) -> CommandResult<Self> {
        if (options.resolve
            && !matches!(
                options.action,
                SecretFileAction::Decrypt
                    | SecretFileAction::ExecEnv
                    | SecretFileAction::ExecFile
                    | SecretFileAction::ExecFifo
            ))
            || (options.cross_vault && !options.resolve)
            || options.recipients.len() > 64 * 1024
            || (!matches!(
                options.action,
                SecretFileAction::Encrypt
                    | SecretFileAction::Rotate
                    | SecretFileAction::ReplaceRecipients
                    | SecretFileAction::Edit
            ) && !options.recipients.trim().is_empty())
            || (matches!(options.action, SecretFileAction::Edit) != options.editor.is_some())
            || (matches!(
                options.action,
                SecretFileAction::ExecEnv | SecretFileAction::ExecFile | SecretFileAction::ExecFifo
            ) != options.command.is_some())
            || (matches!(options.action, SecretFileAction::ExecFile)
                && cfg!(not(any(unix, windows))))
            || (matches!(options.action, SecretFileAction::ExecFifo) && cfg!(not(unix)))
        {
            return Err(ErrorCode::InvalidInput.into());
        }
        let mut users: Vec<UserPublicKey> = Vec::new();
        for text in options
            .recipients
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if users.len() == 16 || text.len() > 4096 {
                return Err(ErrorCode::InvalidInput.into());
            }
            let user = UserPublicKey::parse(text).map_err(|_| ErrorCode::InvalidInput)?;
            if users
                .iter()
                .any(|key| key.fingerprint() == user.fingerprint())
            {
                return Err(ErrorCode::InvalidInput.into());
            }
            users.push(user);
        }
        let command = options
            .command
            .as_ref()
            .map(|command| editing::Editor::parse(&command.program, &command.args))
            .transpose()?;
        if matches!(
            options.action,
            SecretFileAction::ExecFile | SecretFileAction::ExecFifo
        ) && !command
            .as_ref()
            .is_some_and(editing::Editor::has_file_placeholder)
        {
            return Err(ErrorCode::InvalidInput.into());
        }
        Ok(Self {
            format: options.format,
            action: options.action,
            users,
            resolve: options.resolve,
            cross_vault: options.cross_vault,
            password_file: None,
            editor: options
                .editor
                .as_ref()
                .map(|editor| editing::Editor::parse(&editor.program, &editor.args))
                .transpose()?,
            command,
        })
    }

    fn pick_execution(
        &self,
        app: &AppHandle,
        session: &Session,
        vault: VaultId,
        generation: u64,
        source: &Path,
    ) -> CommandResult<bool> {
        let command = self.command.as_ref().ok_or(ErrorCode::InvalidInput)?;
        let Some(directory) = app
            .dialog()
            .file()
            .set_title(crate::native_text::tr(
                "Choose working directory",
                "Выберите рабочий каталог",
            ))
            .blocking_pick_folder()
        else {
            return Ok(false);
        };
        let directory = directory.into_path().map_err(|e| internal(&e))?;
        let execution = execution::Execution {
            command,
            format: self
                .format
                .map_or_else(|| Format::from_name(&source.to_string_lossy()), from_dto),
            source,
            directory: &directory,
            resolve: self.resolve,
            cross_vault: self.cross_vault,
        };
        match self.action {
            SecretFileAction::ExecEnv => {
                if !execution.approve(app, session, vault, generation)? {
                    return Ok(false);
                }
                execution.run(session, vault, generation)?;
            }
            #[cfg(any(unix, windows))]
            SecretFileAction::ExecFile => {
                if !temporary::approve(&execution, app, session, vault, generation)? {
                    return Ok(false);
                }
                temporary::run(&execution, session, vault, generation)?;
            }
            #[cfg(unix)]
            SecretFileAction::ExecFifo => {
                if !fifo::approve(&execution, app, session, vault, generation)? {
                    return Ok(false);
                }
                fifo::run(&execution, session, vault, generation)?;
            }
            _ => return Err(ErrorCode::InvalidInput.into()),
        }
        Ok(true)
    }
}

pub(super) fn pick(
    app: &AppHandle,
    s: &Session,
    vault: VaultId,
    options: &SecretFileOptions,
) -> CommandResult<bool> {
    let generation = s.with_vault_id(vault, |_| Ok(s.generation()))?;
    let mut operation = Transform::parse(options)?;
    let Some(source) = app.dialog().file().blocking_pick_file() else {
        return Ok(false);
    };
    let source = source.into_path().map_err(|e| internal(&e))?;
    if operation.command.is_some() {
        return operation.pick_execution(app, s, vault, generation, &source);
    }
    if matches!(operation.action, SecretFileAction::ImportAnsible) {
        let Some(password_file) = app
            .dialog()
            .file()
            .set_title(crate::native_text::tr(
                "Choose Ansible Vault password file",
                "Выберите файл пароля Ansible Vault",
            ))
            .blocking_pick_file()
        else {
            return Ok(false);
        };
        operation.password_file = Some(password_file.into_path().map_err(|e| internal(&e))?);
    }
    let name = if matches!(operation.action, SecretFileAction::ImportAnsible) {
        import_name(&source, operation.format)
    } else {
        suggested_name(&source, operation.action)
    };
    let picked = app.dialog().file().set_file_name(name).blocking_save_file();
    let Some(destination) = picked
        .map(FilePath::into_path)
        .transpose()
        .map_err(|e| internal(&e))?
    else {
        return Ok(false);
    };
    if matches!(operation.action, SecretFileAction::ReplaceRecipients)
        && !replacement::approve(app, s, vault, generation, &operation.users)
    {
        return Ok(false);
    }
    if matches!(operation.action, SecretFileAction::Rotate)
        && !operation.users.is_empty()
        && !rotation::approve(app, s, vault, generation, &operation.users)
    {
        return Ok(false);
    }
    if let Some(editor) = &operation.editor
        && !editing::approve(app, s, vault, generation, editor, &operation.users)
    {
        return Ok(false);
    }
    transform(s, vault, generation, &operation, &source, &destination)?;
    Ok(true)
}

fn transform(
    s: &Session,
    vault: VaultId,
    generation: u64,
    operation: &Transform,
    source: &Path,
    destination: &Path,
) -> CommandResult<()> {
    if let Some(editor) = &operation.editor {
        let format = operation
            .format
            .map_or_else(|| Format::from_name(&source.to_string_lossy()), from_dto);
        return editing::Edit {
            editor,
            format,
            users: &operation.users,
            source,
            destination,
        }
        .run(s, vault, generation);
    }
    s.with_account(|account| {
        if s.generation() != generation {
            return Err(ErrorCode::Locked.into());
        }
        let v = account
            .vaults()
            .iter()
            .find(|v| v.id() == vault)
            .ok_or(ErrorCode::NotFound)?;
        let mut format = operation
            .format
            .map_or_else(|| Format::from_name(&source.to_string_lossy()), from_dto);
        if matches!(operation.action, SecretFileAction::ImportAnsible)
            && operation.format.is_none()
            && format == Format::Binary
        {
            format = Format::Yaml;
        }
        let bytes = read(source)?;
        let password = operation
            .password_file
            .as_deref()
            .map(read_password)
            .transpose()?;
        let ring = if operation.cross_vault {
            VaultRing::with_reference_vaults(v, account.vaults())
        } else {
            VaultRing::new(v)
        };
        let transformed = match operation.action {
            SecretFileAction::Decrypt => {
                rs_pass_devsecrets::decrypt(&bytes, format, &ring, operation.resolve)
            }
            SecretFileAction::Encrypt => rs_pass_devsecrets::encrypt(
                &bytes,
                format,
                &Recipients {
                    vault: true,
                    users: operation.users.clone(),
                },
                &ring,
            )
            .map(Zeroizing::new),
            SecretFileAction::Edit
            | SecretFileAction::ExecEnv
            | SecretFileAction::ExecFile
            | SecretFileAction::ExecFifo => {
                return Err(ErrorCode::InvalidInput.into());
            }
            SecretFileAction::Rotate => {
                rotation::rotate(&bytes, format, &operation.users, &ring).map(Zeroizing::new)
            }
            SecretFileAction::ReplaceRecipients => {
                replacement::encrypt(&bytes, format, &operation.users, &ring).map(Zeroizing::new)
            }
            SecretFileAction::ImportAnsible => import_ansible(
                &bytes,
                format,
                password.as_ref().ok_or(ErrorCode::InvalidInput)?,
                &ring,
            )
            .map(Zeroizing::new),
        }
        .map_err(|e| CommandError::caused(ErrorCode::SecretFileFailed, &e))?;
        if u64::try_from(transformed.len()).unwrap_or(u64::MAX) > MAX_BYTES {
            return Err(ErrorCode::UnsupportedFile.into());
        }
        write_new(destination, &transformed)
    })
}

fn import_ansible(
    bytes: &[u8],
    format: Format,
    password: &SecretString,
    ring: &VaultRing<'_>,
) -> rs_pass_devsecrets::Result<Vec<u8>> {
    let plain = rs_pass_devsecrets::ansible_vault_import(bytes, password, format)?;
    if u64::try_from(plain.len()).unwrap_or(u64::MAX) > MAX_BYTES {
        return Err(rs_pass_devsecrets::Error::Parse {
            format,
            reason: "imported file exceeds desktop size limit".to_owned(),
        });
    }
    rs_pass_devsecrets::encrypt(
        &plain,
        format,
        &Recipients {
            vault: true,
            users: Vec::new(),
        },
        ring,
    )
}

fn read_password(path: &Path) -> CommandResult<SecretString> {
    let bytes = read_limited(path, 64 * 1024)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| ErrorCode::InvalidInput)?;
    let text = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if text.is_empty() || text.contains(['\r', '\n']) {
        return Err(ErrorCode::InvalidInput.into());
    }
    Ok(SecretString::from(text.to_owned()))
}

fn read(path: &Path) -> CommandResult<Zeroizing<Vec<u8>>> {
    read_limited(path, MAX_BYTES)
}

fn read_limited(path: &Path, limit: u64) -> CommandResult<Zeroizing<Vec<u8>>> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        // Nonblocking open prevents a picked FIFO from holding the session lock indefinitely.
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| internal(&std::io::Error::from(e)))?;
        File::from(fd)
    };
    #[cfg(not(unix))]
    let file = File::open(path).map_err(|e| internal(&e))?;
    let metadata = file.metadata().map_err(|e| internal(&e))?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(ErrorCode::UnsupportedFile.into());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| internal(&e))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(ErrorCode::UnsupportedFile.into());
    }
    Ok(bytes)
}

fn import_name(source: &Path, format: Option<SecretFileFormat>) -> String {
    let format = format.map_or_else(
        || match Format::from_name(&source.to_string_lossy()) {
            Format::Binary => Format::Yaml,
            format => format,
        },
        from_dto,
    );
    let extension = match format {
        Format::Json => "json",
        Format::Yaml => "yaml",
        Format::Toml => "toml",
        Format::Env => "env",
        Format::Ini => "ini",
        _ => "bin",
    };
    let stem = source.file_stem().unwrap_or_default().to_string_lossy();
    format!("{stem}.rs-pass.{extension}")
}

fn write_new(path: &Path, bytes: &[u8]) -> CommandResult<()> {
    let parent = path.parent().ok_or(ErrorCode::InvalidInput)?;
    let mut staged = tempfile::NamedTempFile::new_in(parent).map_err(|e| internal(&e))?;
    staged.write_all(bytes).map_err(|e| internal(&e))?;
    staged.flush().map_err(|e| internal(&e))?;
    staged
        .persist_noclobber(path)
        .map_err(|e| match e.error.kind() {
            ErrorKind::AlreadyExists => CommandError::caused(ErrorCode::FileExists, &e.error),
            _ => internal(&e.error),
        })?;
    Ok(())
}

const fn from_dto(format: SecretFileFormat) -> Format {
    match format {
        SecretFileFormat::Json => Format::Json,
        SecretFileFormat::Yaml => Format::Yaml,
        SecretFileFormat::Toml => Format::Toml,
        SecretFileFormat::Env => Format::Env,
        SecretFileFormat::Ini => Format::Ini,
        SecretFileFormat::Binary => Format::Binary,
    }
}

fn suggested_name(source: &Path, action: SecretFileAction) -> String {
    let name = source.file_name().unwrap_or_default().to_string_lossy();
    if matches!(action, SecretFileAction::Decrypt) {
        if name.contains(".rs-pass") {
            name.replacen(".rs-pass", "", 1)
        } else {
            format!("decrypted-{name}")
        }
    } else if matches!(action, SecretFileAction::ReplaceRecipients) {
        if let Some((stem, ext)) = name.rsplit_once('.') {
            format!("{stem}.recipients.{ext}")
        } else {
            format!("{name}.recipients")
        }
    } else if matches!(action, SecretFileAction::Edit) {
        if let Some((stem, ext)) = name.rsplit_once('.') {
            format!("{stem}.edited.{ext}")
        } else {
            format!("{name}.edited")
        }
    } else if matches!(action, SecretFileAction::Rotate) {
        if let Some((stem, ext)) = name.rsplit_once('.') {
            format!("{stem}.rotated.{ext}")
        } else {
            format!("{name}.rotated")
        }
    } else if let Some((stem, ext)) = name.rsplit_once('.') {
        format!("{stem}.rs-pass.{ext}")
    } else {
        format!("{name}.rs-pass")
    }
}

#[cfg(test)]
mod tests;
