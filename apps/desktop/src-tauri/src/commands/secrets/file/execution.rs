//! Native-approved environment execution; no plaintext files or IPC payloads.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use rs_pass_devsecrets::Format;
use rs_pass_model::VaultId;
use tauri::AppHandle;
use zeroize::Zeroizing;

use super::super::ring::VaultRing;
use super::editing::{Editor, EditorChild, unsafe_for_approval};
use crate::error::{CommandError, CommandResult, ErrorCode, internal};
use crate::native_dialog::{Confirm, confirm_unless};
use crate::native_text::{tr, trf};
use crate::state::Session;

const RUN_TIMEOUT: Duration = Duration::from_mins(30);

pub(super) struct Execution<'a> {
    pub command: &'a Editor,
    pub format: Format,
    pub source: &'a Path,
    pub directory: &'a Path,
    pub resolve: bool,
    pub cross_vault: bool,
}

impl Execution<'_> {
    pub(super) fn approve(
        &self,
        app: &AppHandle,
        session: &Session,
        vault: VaultId,
        generation: u64,
    ) -> CommandResult<bool> {
        let directory = self.directory_text()?;
        let scope = self.reference_scope();
        Ok(confirm_unless(
            app,
            Confirm {
                title: tr(
                    "Run with secret environment?",
                    "Запустить с секретами в окружении?",
                ),
                message: trf(
                    "This program receives the file's top-level scalar secrets as environment variables. Trust its executable, scripts, libraries and inherited environment: it can copy, write or transmit those values. Executable bytes are not pinned.\n\nVault UUID: {}\nExecutable, then each literal argument (JSON quoted):\n{}\nWorking directory (JSON quoted):\n{}\nReference reads: {}\n\nNo implicit shell, plaintext temporary file or source change. Standard input/output/error are disconnected. Locking or a 30-minute timeout stops and reaps the direct child only; descendants and copied secrets remain. A crash may leave processes running. A successful exit reports completion; all other exits report failure.",
                    "Программа получит секреты из скалярных полей верхнего уровня файла в переменных окружения. Доверяйте её исполняемому файлу, скриптам, библиотекам и унаследованному окружению: она сможет копировать, записывать и передавать эти значения. Байты исполняемого файла не фиксируются.\n\nUUID хранилища: {}\nИсполняемый файл, затем каждый буквальный аргумент (в кавычках JSON):\n{}\nРабочий каталог (в кавычках JSON):\n{}\nЧтение ссылок: {}\n\nНет неявной оболочки, временного открытого файла или изменения исходника. Стандартный ввод/вывод/ошибки отключены. Блокировка или тайм-аут 30 минут останавливает и дожидается только прямого процесса; потомки и копии секретов остаются. После сбоя процессы могут продолжить работу. Успешный выход сообщает о завершении; остальные выходы — об ошибке.",
                    &[
                        &vault.to_string(),
                        &self.command.description(),
                        &serde_json::to_string(directory).map_err(|e| internal(&e))?,
                        scope,
                    ],
                ),
                allow: tr("Run command", "Запустить команду"),
                deny: tr("Cancel", "Отмена"),
            },
            Duration::from_secs(120),
            || session.generation() != generation,
        ))
    }

    pub(super) fn reference_scope(&self) -> &'static str {
        if self.cross_vault {
            tr(
                "Other open local account vaults allowed",
                "Разрешены другие открытые локальные хранилища аккаунта",
            )
        } else if self.resolve {
            tr(
                "Selected local vault only",
                "Только выбранное локальное хранилище",
            )
        } else {
            tr(
                "Off — references stay literal",
                "Выключено — ссылки остаются буквальными",
            )
        }
    }

    pub(super) fn directory_text(&self) -> CommandResult<&str> {
        let text = self.directory.to_str().ok_or(ErrorCode::InvalidInput)?;
        if !self.directory.is_absolute()
            || text.len() > 4096
            || text.chars().any(unsafe_for_approval)
        {
            return Err(ErrorCode::InvalidInput.into());
        }
        Ok(text)
    }

    pub(super) fn run(
        &self,
        session: &Session,
        vault: VaultId,
        generation: u64,
    ) -> CommandResult<()> {
        self.run_timed(session, vault, generation, RUN_TIMEOUT)
    }

    fn run_timed(
        &self,
        session: &Session,
        vault: VaultId,
        generation: u64,
        timeout: Duration,
    ) -> CommandResult<()> {
        self.directory_text()?;
        if self.format == Format::Binary || (self.cross_vault && !self.resolve) {
            return Err(ErrorCode::InvalidInput.into());
        }
        let mut child = session.with_account(|account| {
            if session.generation() != generation {
                return Err(ErrorCode::Locked.into());
            }
            let v = account
                .vaults()
                .iter()
                .find(|v| v.id() == vault)
                .ok_or(ErrorCode::NotFound)?;
            let bytes = super::read(self.source)?;
            let ring = if self.cross_vault {
                VaultRing::with_reference_vaults(v, account.vaults())
            } else {
                VaultRing::new(v)
            };
            let values = rs_pass_devsecrets::env_values_with_resolution(
                &bytes,
                self.format,
                &ring,
                self.resolve,
            )
            .map_err(|e| CommandError::caused(ErrorCode::SecretFileFailed, &e))?;
            validate_environment(&values)?;
            let mut command = self.command.command();
            command
                .current_dir(self.directory)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .env_remove("RS_PASS_SERVICE_TOKEN");
            for (name, value) in &values {
                command.env(name, value.as_str());
            }
            let child = command.spawn().map_err(|e| internal(&e))?;
            // Drop the process builder and zeroizing values before releasing the account lock.
            Ok(EditorChild(Some(child)))
        })?;
        let result = child.wait(session, generation, timeout);
        let cleanup = child.stop();
        result.and(cleanup)
    }
}

fn validate_environment(values: &[(String, Zeroizing<String>)]) -> CommandResult<()> {
    let mut names = BTreeSet::new();
    let mut bytes = 0usize;
    if values.len() > 4096 {
        return Err(ErrorCode::UnsupportedFile.into());
    }
    for (name, value) in values {
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .enumerate()
                .all(|(i, c)| c == b'_' || c.is_ascii_alphabetic() || (i > 0 && c.is_ascii_digit()))
            || name.eq_ignore_ascii_case("RS_PASS_SERVICE_TOKEN")
            || value.contains('\0')
        {
            return Err(ErrorCode::InvalidInput.into());
        }
        #[cfg(windows)]
        let canonical = name.to_ascii_uppercase();
        #[cfg(not(windows))]
        let canonical = name.clone();
        if !names.insert(canonical) {
            return Err(ErrorCode::InvalidInput.into());
        }
        bytes = bytes
            .checked_add(name.len())
            .and_then(|n| n.checked_add(value.len()))
            .filter(|n| u64::try_from(*n).unwrap_or(u64::MAX) <= super::MAX_BYTES)
            .ok_or(ErrorCode::UnsupportedFile)?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests;
