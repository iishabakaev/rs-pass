//! Explicitly approved external editing; plaintext never crosses IPC.

#[cfg(unix)]
use std::fs::File;
use std::fs::OpenOptions;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rs_pass_crypto::UserPublicKey;
use rs_pass_devsecrets::{Format, Recipients};
use rs_pass_model::VaultId;
use tauri::AppHandle;
use zeroize::Zeroizing;

use super::super::ring::VaultRing;
use crate::error::{CommandError, CommandResult, ErrorCode, internal};
use crate::native_dialog::{Confirm, confirm_unless};
use crate::native_text::{tr, trf};
use crate::state::Session;

const EDIT_TIMEOUT: Duration = Duration::from_mins(30);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Debug)]
pub(super) struct Editor {
    program: String,
    args: Vec<String>,
}

impl Editor {
    pub(super) fn parse(program: &str, args: &[String]) -> CommandResult<Self> {
        if program.is_empty()
            || !Path::new(program).is_absolute()
            || args.len() > 16
            || program
                .len()
                .saturating_add(args.iter().map(String::len).sum::<usize>())
                > 4096
            || std::iter::once(program)
                .chain(args.iter().map(String::as_str))
                .any(|text| text.chars().any(unsafe_for_approval))
        {
            return Err(ErrorCode::InvalidInput.into());
        }
        #[cfg(windows)]
        if !Path::new(program)
            .extension()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        {
            // Batch files use cmd.exe's argument parsing, violating literal-argument consent.
            return Err(ErrorCode::InvalidInput.into());
        }
        Ok(Self {
            program: program.to_owned(),
            args: args.to_vec(),
        })
    }

    pub(super) fn description(&self) -> String {
        // Quoting keeps argument boundaries visible. It is display only, never a shell command.
        std::iter::once(&self.program)
            .chain(&self.args)
            .map(|arg| serde_json::to_string(arg).unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub(super) fn command(&self) -> Command {
        let mut command = Command::new(&self.program);
        command.args(&self.args);
        command
    }

    pub(super) fn has_file_placeholder(&self) -> bool {
        self.args.iter().any(|arg| arg.contains("{}"))
    }

    #[cfg(any(unix, windows))]
    pub(super) fn command_with_file(&self, path: &Path) -> CommandResult<Command> {
        if !self.has_file_placeholder() {
            return Err(ErrorCode::InvalidInput.into());
        }
        let mut command = Command::new(&self.program);
        for arg in &self.args {
            let mut replaced = std::ffi::OsString::new();
            for (i, part) in arg.split("{}").enumerate() {
                if i > 0 {
                    replaced.push(path);
                }
                replaced.push(part);
            }
            command.arg(replaced);
        }
        Ok(command)
    }
}

// Reject text that could reorder, hide or split the native approval. Never sanitize an
// argument and then execute a different value from the one the user approved.
pub(super) fn unsafe_for_approval(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}')
}

pub(super) fn approve(
    app: &AppHandle,
    session: &Session,
    vault: VaultId,
    generation: u64,
    editor: &Editor,
    users: &[UserPublicKey],
) -> bool {
    confirm_unless(
        app,
        Confirm {
            title: tr(
                "Edit secret file externally?",
                "Редактировать секреты внешним редактором?",
            ),
            message: trf(
                "This program may read and change the decrypted file. Use a trusted editor that waits until editing is finished. Configure its backups, swap, recovery and cloud uploads appropriately.\n\nVault UUID: {}\nExecutable, then each literal argument (JSON quoted):\n{}\nUser-key fingerprints (SHA-256):\n{}\n\nCompare every key with a trusted source. The source must contain exactly this vault and these users. Source metadata never authorizes recipients. Editing retains the file key: old key holders can still decrypt changed values.\n\nThe private temporary file path is appended as the final argument. No shell is used. Plaintext exists in that temporary file while the editor runs. A lock or 30-minute timeout cancels publication and stops the direct process, but cannot revoke copies or stop detached descendants. OS/editor file locks can prevent cleanup and saving; crash cleanup is not guaranteed. The source stays unchanged; a new encrypted destination is written only after successful exit.",
                "Программа сможет читать и изменять расшифрованный файл. Используйте доверенный редактор, который ждёт завершения редактирования. Настройте его резервные копии, swap, восстановление и облачную загрузку.\n\nUUID хранилища: {}\nИсполняемый файл, затем каждый буквальный аргумент (в кавычках JSON):\n{}\nОтпечатки ключей пользователей (SHA-256):\n{}\n\nСверьте каждый ключ с доверенным источником. Исходник должен содержать в точности это хранилище и этих пользователей. Метаданные исходника не разрешают доступ получателям. Редактирование сохраняет ключ файла: обладатели старого ключа смогут расшифровать изменённые значения.\n\nПуть к приватному временному файлу добавляется последним аргументом. Оболочка не используется. Во время работы редактора временный файл содержит открытые данные. Блокировка или тайм-аут 30 минут отменяет сохранение и останавливает прямой процесс, но не отзывает копии и не останавливает отделившиеся дочерние процессы. Блокировки файлов ОС или редактором могут помешать очистке и сохранению; очистка после сбоя не гарантируется. Исходник не меняется; новый зашифрованный файл сохраняется только после успешного завершения.",
                &[
                    &vault.to_string(),
                    &editor.description(),
                    &super::replacement::fingerprints(users),
                ],
            ),
            allow: tr("Open editor", "Открыть редактор"),
            deny: tr("Cancel", "Отмена"),
        },
        Duration::from_secs(120),
        || session.generation() != generation,
    )
}

#[derive(Debug)]
pub(super) struct Edit<'a> {
    pub(super) editor: &'a Editor,
    pub(super) format: Format,
    pub(super) users: &'a [UserPublicKey],
    pub(super) source: &'a Path,
    pub(super) destination: &'a Path,
}

impl Edit<'_> {
    pub(super) fn run(
        &self,
        session: &Session,
        vault: VaultId,
        generation: u64,
    ) -> CommandResult<()> {
        self.run_timed(session, vault, generation, EDIT_TIMEOUT)
    }

    fn run_timed(
        &self,
        session: &Session,
        vault: VaultId,
        generation: u64,
        timeout: Duration,
    ) -> CommandResult<()> {
        let mut editing = session.with_vault_id(vault, |v| {
            check_generation(session, generation)?;
            let original = super::read(self.source)?;
            super::roster::validate(&original, self.format, vault, self.users)
                .map_err(|e| secret_error(&e))?;
            let plain =
                rs_pass_devsecrets::decrypt(&original, self.format, &VaultRing::new(v), false)
                    .map_err(|e| secret_error(&e))?;
            check_size(plain.len())?;
            RunningEdit::start(self.editor, self.format, original, &plain)
        })?;
        // No account lock or key is retained while an external program runs.
        let result = editing
            .child
            .wait(session, generation, timeout)
            .and_then(|()| {
                session.with_vault_id(vault, |v| {
                    check_generation(session, generation)?;
                    let plain = read_edited(&editing.path)?;
                    let ring = VaultRing::new(v);
                    let encrypted = Zeroizing::new(
                        if self.users.is_empty() {
                            rs_pass_devsecrets::reencrypt(
                                &editing.original,
                                &plain,
                                self.format,
                                &ring,
                            )
                        } else {
                            rs_pass_devsecrets::reencrypt_for_recipients(
                                &editing.original,
                                &plain,
                                self.format,
                                &Recipients {
                                    vault: true,
                                    users: self.users.to_vec(),
                                },
                                &ring,
                            )
                        }
                        .map_err(|e| secret_error(&e))?,
                    );
                    check_size(encrypted.len())?;
                    // A refused cleanup must not be reported as a successful save.
                    editing.cleanup()?;
                    super::write_new(self.destination, &encrypted)
                })
            });
        let cleanup = editing.cleanup();
        result.and(cleanup)
    }
}

fn secret_error(error: &rs_pass_devsecrets::Error) -> CommandError {
    CommandError::caused(ErrorCode::SecretFileFailed, error)
}

fn check_generation(session: &Session, generation: u64) -> CommandResult<()> {
    if session.generation() != generation {
        return Err(ErrorCode::Locked.into());
    }
    Ok(())
}

fn check_size(length: usize) -> CommandResult<()> {
    if u64::try_from(length).unwrap_or(u64::MAX) > super::MAX_BYTES {
        return Err(ErrorCode::UnsupportedFile.into());
    }
    Ok(())
}

struct RunningEdit {
    // Drop stops and reaps the direct child before the plaintext directory is removed.
    child: EditorChild,
    directory: Option<tempfile::TempDir>,
    path: PathBuf,
    original: Zeroizing<Vec<u8>>,
}

impl RunningEdit {
    fn cleanup(&mut self) -> CommandResult<()> {
        self.child.stop()?;
        if let Some(directory) = self.directory.take() {
            directory.close().map_err(|e| internal(&e))?;
        }
        Ok(())
    }

    fn start(
        editor: &Editor,
        format: Format,
        original: Zeroizing<Vec<u8>>,
        plain: &[u8],
    ) -> CommandResult<Self> {
        let mut builder = tempfile::Builder::new();
        builder.prefix("rs-pass-edit-");
        #[cfg(unix)]
        builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
        let directory = builder.tempdir().map_err(|e| internal(&e))?;
        match Self::spawn(editor, format, directory.path(), plain) {
            Ok((child, path)) => Ok(Self {
                child,
                directory: Some(directory),
                path,
                original,
            }),
            Err(error) => {
                directory.close().map_err(|e| internal(&e))?;
                Err(error)
            }
        }
    }

    fn spawn(
        editor: &Editor,
        format: Format,
        directory: &Path,
        plain: &[u8],
    ) -> CommandResult<(EditorChild, PathBuf)> {
        let extension = match format {
            Format::Json => "json",
            Format::Yaml => "yaml",
            Format::Toml => "toml",
            Format::Env => "env",
            Format::Ini => "ini",
            _ => "bin",
        };
        let path = directory.join(format!("secrets.{extension}"));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&path).map_err(|e| internal(&e))?;
        file.write_all(plain).map_err(|e| internal(&e))?;
        file.flush().map_err(|e| internal(&e))?;
        drop(file);
        let child = Command::new(&editor.program)
            .args(&editor.args)
            .arg(&path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .env_remove("RS_PASS_SERVICE_TOKEN")
            .spawn()
            .map_err(|e| internal(&e))?;
        Ok((EditorChild(Some(child)), path))
    }
}

pub(super) struct EditorChild(pub(super) Option<Child>);

impl EditorChild {
    pub(super) fn stop(&mut self) -> CommandResult<()> {
        if let Some(child) = self.0.as_mut() {
            if child.try_wait().map_err(|e| internal(&e))?.is_none() {
                child.kill().map_err(|e| internal(&e))?;
                child.wait().map_err(|e| internal(&e))?;
            }
            self.0 = None;
        }
        Ok(())
    }

    pub(super) fn wait(
        &mut self,
        session: &Session,
        generation: u64,
        timeout: Duration,
    ) -> CommandResult<()> {
        let started = Instant::now();
        loop {
            check_generation(session, generation)?;
            if started.elapsed() >= timeout {
                return Err(ErrorCode::SecretFileFailed.into());
            }
            let child = self.0.as_mut().ok_or(ErrorCode::SecretFileFailed)?;
            if let Some(status) = child.try_wait().map_err(|e| internal(&e))? {
                self.0 = None;
                return if status.success() {
                    Ok(())
                } else {
                    Err(ErrorCode::SecretFileFailed.into())
                };
            }
            std::thread::sleep(POLL_INTERVAL.min(timeout.saturating_sub(started.elapsed())));
        }
    }
}

impl Drop for EditorChild {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn read_edited(path: &Path) -> CommandResult<Zeroizing<Vec<u8>>> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| internal(&std::io::Error::from(e)))?;
        File::from(fd)
    };
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt as _;
        // FILE_FLAG_OPEN_REPARSE_POINT: inspect the picked object, never follow a link.
        OpenOptions::new()
            .read(true)
            .custom_flags(0x0020_0000)
            .open(path)
            .map_err(|e| internal(&e))?
    };
    let metadata = file.metadata().map_err(|e| internal(&e))?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        // FILE_ATTRIBUTE_REPARSE_POINT includes symlinks and other redirections.
        if metadata.file_attributes() & 0x0400 != 0 {
            return Err(ErrorCode::UnsupportedFile.into());
        }
    }
    if !metadata.is_file() || metadata.len() > super::MAX_BYTES {
        return Err(ErrorCode::UnsupportedFile.into());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(super::MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| internal(&e))?;
    check_size(bytes.len())?;
    Ok(bytes)
}

#[cfg(all(test, unix))]
mod tests;
