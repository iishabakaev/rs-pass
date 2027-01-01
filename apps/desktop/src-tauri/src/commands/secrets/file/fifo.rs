//! One-read Unix plaintext delivery with cancellation during nonblocking I/O.

use std::fs::File;
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use nix::sys::stat::Mode;
use nix::unistd::mkfifo;
use rs_pass_model::VaultId;
use rustix::fs::{OFlags, open};
use rustix::io::Errno;
use tauri::AppHandle;
use zeroize::Zeroizing;

use super::super::ring::VaultRing;
use super::editing::EditorChild;
use super::execution::Execution;
use crate::error::{CommandError, CommandResult, ErrorCode, internal};
use crate::native_dialog::{Confirm, confirm_unless};
use crate::native_text::{tr, trf};
use crate::state::Session;

const POLL_INTERVAL: Duration = Duration::from_millis(20);

pub(super) fn approve(
    execution: &Execution<'_>,
    app: &AppHandle,
    session: &Session,
    vault: VaultId,
    generation: u64,
) -> CommandResult<bool> {
    let directory = execution.directory_text()?;
    Ok(confirm_unless(
        app,
        Confirm {
            title: tr(
                "Run with one-read secret FIFO?",
                "Запустить с одноразовым FIFO секретов?",
            ),
            message: trf(
                "This program receives the complete decrypted file through a one-read FIFO. Trust its executable, scripts, libraries and inherited environment: it can copy or transmit the plaintext. Executable bytes are not pinned.\n\nVault UUID: {}\nExecutable, then each argument template (JSON quoted):\n{}\nWorking directory (JSON quoted):\n{}\nReference reads: {}\n\nEvery exact {} in an argument is replaced once with the private FIFO path; the executable is never substituted. No implicit shell or appended argument. A 0600 FIFO in a 0700 directory streams plaintext without a regular plaintext file. Read once without seeking or reopening; the name is removed after writer connection, before plaintext delivery. A missing reader or incomplete delivery causes failure. Completion requires all bytes written, exit code 0 and directory removal; this does not prove the command consumed every byte. Standard input/output/error are disconnected; the inherited service token is removed. The source stays unchanged. Locking or a 30-minute timeout stops and reaps the direct child only. Same-user processes, open descriptors, descendants and copied values remain outside cleanup guarantees. Crashes may leave processes and the pipe directory.",
                "Программа получит весь расшифрованный файл через одноразовый FIFO. Доверяйте её исполняемому файлу, скриптам, библиотекам и унаследованному окружению: она сможет копировать и передавать открытые данные. Байты исполняемого файла не фиксируются.\n\nUUID хранилища: {}\nИсполняемый файл, затем каждый шаблон аргумента (в кавычках JSON):\n{}\nРабочий каталог (в кавычках JSON):\n{}\nЧтение ссылок: {}\n\nКаждое точное {} в аргументе заменяется один раз приватным путём FIFO; в исполняемом файле подстановок нет. Нет неявной оболочки или добавленного аргумента. FIFO 0600 в каталоге 0700 передаёт открытые данные без обычного файла. Читайте один раз без позиционирования и повторного открытия; имя удаляется после подключения писателя, до передачи данных. Отсутствие читателя или неполная передача — ошибка. Успех требует записи всех байтов, кода выхода 0 и удаления каталога; это не доказывает чтение каждого байта командой. Стандартный ввод/вывод/ошибки отключены; унаследованный сервисный токен удаляется. Исходник не меняется. Блокировка или тайм-аут 30 минут останавливает и дожидается только прямого процесса. Процессы того же пользователя, открытые дескрипторы, потомки и копии значений остаются вне гарантий очистки. После сбоя могут остаться процессы и каталог канала.",
                &[
                    &vault.to_string(),
                    &execution.command.description(),
                    &serde_json::to_string(directory).map_err(|e| internal(&e))?,
                    execution.reference_scope(),
                    "{}",
                ],
            ),
            allow: tr("Run command", "Запустить команду"),
            deny: tr("Cancel", "Отмена"),
        },
        Duration::from_secs(120),
        || session.generation() != generation,
    ))
}

pub(super) fn run(
    execution: &Execution<'_>,
    session: &Session,
    vault: VaultId,
    generation: u64,
) -> CommandResult<()> {
    run_timed(
        execution,
        session,
        vault,
        generation,
        Duration::from_mins(30),
    )
}

fn run_timed(
    execution: &Execution<'_>,
    session: &Session,
    vault: VaultId,
    generation: u64,
    timeout: Duration,
) -> CommandResult<()> {
    execution.directory_text()?;
    if !execution.command.has_file_placeholder() || (execution.cross_vault && !execution.resolve) {
        return Err(ErrorCode::InvalidInput.into());
    }
    let mut running = session.with_account(|account| {
        if session.generation() != generation {
            return Err(ErrorCode::Locked.into());
        }
        let selected = account
            .vaults()
            .iter()
            .find(|v| v.id() == vault)
            .ok_or(ErrorCode::NotFound)?;
        let bytes = super::read(execution.source)?;
        let ring = if execution.cross_vault {
            VaultRing::with_reference_vaults(selected, account.vaults())
        } else {
            VaultRing::new(selected)
        };
        let plain = rs_pass_devsecrets::decrypt(&bytes, execution.format, &ring, execution.resolve)
            .map_err(|e| CommandError::caused(ErrorCode::SecretFileFailed, &e))?;
        if u64::try_from(plain.len()).unwrap_or(u64::MAX) > super::MAX_BYTES {
            return Err(ErrorCode::UnsupportedFile.into());
        }
        RunningFifo::start(execution, plain)
    })?;
    // Account keys and lock are gone; only the bounded plaintext survives during delivery.
    let started = Instant::now();
    let result = running
        .deliver(session, generation, started, timeout)
        .and_then(|()| {
            running.child.wait(
                session,
                generation,
                timeout.saturating_sub(started.elapsed()),
            )
        });
    let cleanup = running.cleanup();
    result.and(cleanup)
}

struct RunningFifo {
    // Fallback drop order stops/reaps the child before dropping plaintext and the directory.
    child: EditorChild,
    plain: Option<Zeroizing<Vec<u8>>>,
    directory: Option<tempfile::TempDir>,
    path: PathBuf,
    identity: (u64, u64),
}

impl RunningFifo {
    fn start(execution: &Execution<'_>, plain: Zeroizing<Vec<u8>>) -> CommandResult<Self> {
        let directory = tempfile::Builder::new()
            .prefix("rs-pass-fifo-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .map_err(|e| internal(&e))?;
        let path = directory.path().join("secrets");
        match Self::spawn(execution, &path) {
            Ok((child, identity)) => Ok(Self {
                child,
                plain: Some(plain),
                directory: Some(directory),
                path,
                identity,
            }),
            Err(error) => {
                directory.close().map_err(|e| internal(&e))?;
                Err(error)
            }
        }
    }

    fn spawn(execution: &Execution<'_>, path: &Path) -> CommandResult<(EditorChild, (u64, u64))> {
        mkfifo(path, Mode::S_IRUSR | Mode::S_IWUSR)
            .map_err(|e| internal(&std::io::Error::from(e)))?;
        let metadata = std::fs::symlink_metadata(path).map_err(|e| internal(&e))?;
        let child = execution
            .command
            .command_with_file(path)?
            .current_dir(execution.directory)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .env_remove("RS_PASS_SERVICE_TOKEN")
            .spawn()
            .map_err(|e| internal(&e))?;
        Ok((EditorChild(Some(child)), (metadata.dev(), metadata.ino())))
    }

    fn deliver(
        &mut self,
        session: &Session,
        generation: u64,
        started: Instant,
        timeout: Duration,
    ) -> CommandResult<()> {
        let plain = self.plain.take().ok_or(ErrorCode::SecretFileFailed)?;
        let mut remaining = plain.as_slice();
        let mut writer: Option<File> = None;
        loop {
            self.check_running(session, generation, started, timeout)?;
            let Some(output) = writer.as_mut() else {
                writer = self.open_writer()?;
                if writer.is_some() && remaining.is_empty() {
                    return Ok(());
                }
                if writer.is_none() {
                    std::thread::sleep(
                        POLL_INTERVAL.min(timeout.saturating_sub(started.elapsed())),
                    );
                }
                continue;
            };
            if remaining.is_empty() {
                return Ok(());
            }
            match output.write(remaining) {
                Ok(0) => return Err(ErrorCode::SecretFileFailed.into()),
                Ok(count) => {
                    remaining = &remaining[count..];
                    if remaining.is_empty() {
                        return Ok(());
                    }
                }
                Err(error) if error.kind() == ErrorKind::BrokenPipe => {
                    return Err(ErrorCode::SecretFileFailed.into());
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(
                        POLL_INTERVAL.min(timeout.saturating_sub(started.elapsed())),
                    );
                }
                Err(error) => return Err(internal(&error)),
            }
        }
    }

    fn check_running(
        &mut self,
        session: &Session,
        generation: u64,
        started: Instant,
        timeout: Duration,
    ) -> CommandResult<()> {
        if session.generation() != generation {
            return Err(ErrorCode::Locked.into());
        }
        if started.elapsed() >= timeout {
            return Err(ErrorCode::SecretFileFailed.into());
        }
        let child = self.child.0.as_mut().ok_or(ErrorCode::SecretFileFailed)?;
        if child.try_wait().map_err(|e| internal(&e))?.is_some() {
            self.child.0 = None;
            return Err(ErrorCode::SecretFileFailed.into());
        }
        Ok(())
    }

    fn open_writer(&self) -> CommandResult<Option<File>> {
        let descriptor = match open(
            &self.path,
            OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            rustix::fs::Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NXIO | Errno::INTR) => return Ok(None),
            Err(error) => return Err(internal(&std::io::Error::from(error))),
        };
        let file = File::from(descriptor);
        let metadata = file.metadata().map_err(|e| internal(&e))?;
        if !metadata.file_type().is_fifo() || (metadata.dev(), metadata.ino()) != self.identity {
            return Err(ErrorCode::UnsupportedFile.into());
        }
        // Connected readers keep their descriptors. No later pathname open can receive plaintext.
        std::fs::remove_file(&self.path).map_err(|e| internal(&e))?;
        Ok(Some(file))
    }

    fn cleanup(&mut self) -> CommandResult<()> {
        let stopped = self.child.stop();
        self.plain = None;
        let removed = self.directory.take().map_or(Ok(()), |directory| {
            directory.close().map_err(|e| internal(&e))
        });
        stopped.and(removed)
    }
}

#[cfg(test)]
mod tests;
