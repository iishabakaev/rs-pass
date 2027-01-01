//! Private temporary-file execution with native consent and checked plaintext cleanup.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use rs_pass_devsecrets::Format;
use rs_pass_model::VaultId;
use rs_pass_secret_staging::TemporaryFile;
use tauri::AppHandle;

use super::super::ring::VaultRing;
use super::editing::EditorChild;
use super::execution::Execution;
use crate::error::{CommandError, CommandResult, ErrorCode, internal};
use crate::native_dialog::{Confirm, confirm_unless};
use crate::native_text::{tr, trf};
use crate::state::Session;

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
                "Run with temporary secret file?",
                "Запустить с временным файлом секретов?",
            ),
            message: trf(
                "This program receives the complete decrypted file. Trust its executable, scripts, libraries and inherited environment: it can copy, change or transmit the plaintext. Executable bytes are not pinned.\n\nVault UUID: {}\nExecutable, then each argument template (JSON quoted):\n{}\nWorking directory (JSON quoted):\n{}\nReference reads: {}\n\nEvery exact {} in an argument is replaced once with the private temporary path; the executable is never substituted. No implicit shell or appended argument. Before launch, plaintext is written to a private regular file: mode 0600 in a 0700 directory on Unix; a protected current-user-only ACL on both objects on Windows. Windows staging refuses volumes without enforced ACLs; privileged administrators and system backup access remain outside that protection. Standard input/output/error are disconnected; the inherited service token is removed. The source stays unchanged. Successful exit plus directory removal reports completion. Locking or a 30-minute timeout stops and reaps the direct child only. OS locks or changed permissions can prevent cleanup; crashes may leave plaintext and processes. Removal is not secure erasure. Descendants, copies and open descriptors remain outside this cleanup guarantee.",
                "Программа получит весь расшифрованный файл. Доверяйте её исполняемому файлу, скриптам, библиотекам и унаследованному окружению: она сможет копировать, изменять и передавать открытые данные. Байты исполняемого файла не фиксируются.\n\nUUID хранилища: {}\nИсполняемый файл, затем каждый шаблон аргумента (в кавычках JSON):\n{}\nРабочий каталог (в кавычках JSON):\n{}\nЧтение ссылок: {}\n\nКаждое точное {} в аргументе заменяется один раз приватным временным путём; в исполняемом файле подстановок нет. Нет неявной оболочки или добавленного аргумента. До запуска открытые данные записываются в приватный обычный файл: 0600 в каталоге 0700 на Unix; защищённый ACL только для текущего пользователя на обоих объектах в Windows. В Windows тома без действующих ACL отклоняются; привилегированные администраторы и системный доступ резервного копирования остаются вне этой защиты. Стандартный ввод/вывод/ошибки отключены; унаследованный сервисный токен удаляется. Исходник не меняется. Успех означает завершение с кодом 0 и удаление каталога. Блокировка или тайм-аут 30 минут останавливает и дожидается только прямого процесса. Блокировки ОС или изменённые права могут помешать очистке; после сбоя могут остаться открытые данные и процессы. Удаление не гарантирует стирание с носителя. Потомки, копии и открытые дескрипторы остаются вне гарантии очистки.",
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
        let v = account
            .vaults()
            .iter()
            .find(|v| v.id() == vault)
            .ok_or(ErrorCode::NotFound)?;
        let bytes = super::read(execution.source)?;
        let ring = if execution.cross_vault {
            VaultRing::with_reference_vaults(v, account.vaults())
        } else {
            VaultRing::new(v)
        };
        // This operation grants no recipient authority: only the fully verified plaintext is used.
        let plain = rs_pass_devsecrets::decrypt(&bytes, execution.format, &ring, execution.resolve)
            .map_err(|e| CommandError::caused(ErrorCode::SecretFileFailed, &e))?;
        if u64::try_from(plain.len()).unwrap_or(u64::MAX) > super::MAX_BYTES {
            return Err(ErrorCode::UnsupportedFile.into());
        }
        RunningFile::start(execution, &plain)
    })?;
    // Keys, plaintext buffers and the account lock are released before waiting.
    let result = running.child.wait(session, generation, timeout);
    let cleanup = running.cleanup();
    result.and(cleanup)
}

struct RunningFile {
    // Field drop order stops/reaps the child before best-effort directory removal.
    child: EditorChild,
    file: Option<TemporaryFile>,
}

impl RunningFile {
    fn start(execution: &Execution<'_>, plain: &[u8]) -> CommandResult<Self> {
        let extension = match execution.format {
            Format::Json => "json",
            Format::Yaml => "yaml",
            Format::Toml => "toml",
            Format::Env => "env",
            Format::Ini => "ini",
            _ => "bin",
        };
        let file =
            TemporaryFile::new(&format!("secrets.{extension}"), plain).map_err(|e| internal(&e))?;
        match Self::spawn(execution, file.path()) {
            Ok(child) => Ok(Self {
                child,
                file: Some(file),
            }),
            Err(error) => {
                file.close().map_err(|e| internal(&e))?;
                Err(error)
            }
        }
    }

    fn spawn(execution: &Execution<'_>, path: &Path) -> CommandResult<EditorChild> {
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
        Ok(EditorChild(Some(child)))
    }

    fn cleanup(&mut self) -> CommandResult<()> {
        self.child.stop()?;
        if let Some(file) = self.file.take() {
            file.close().map_err(|e| internal(&e))?;
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests;
