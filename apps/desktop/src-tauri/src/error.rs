//! Command errors sent to the UI: stable codes, never values or paths
//! (`docs/product/error-codes.md`).

use rs_pass_diagnostics::{Cause, Code, Component, Step};
use serde::Serialize;
use specta::Type;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Locked,
    WrongPassword,
    SecretKeyRequired,
    NotFound,
    /// A signed revision changed after the user opened the item.
    ItemChanged,
    InvalidInput,
    TravelActive,
    AlreadyInitialized,
    /// Import or export file needs a password.
    PasswordRequired,
    /// Import file cost above the KDF cap (`docs/product/import-export.md`).
    KdfLimit,
    UnsupportedFile,
    FileExists,
    /// Online breach check not enabled on this device.
    BreachCheckDisabled,
    /// HIBP unreachable or answered badly; no result is shown.
    BreachServiceUnavailable,
    /// Sync not set up for this vault.
    NotAttached,
    ShareServerRequired,
    ShareUnavailable,
    SharePassphrase,
    ShareUnsupportedItem,
    ShareSize,
    /// Folder or server holds another vault.
    FolderMismatch,
    /// Join: folder holds no vault (or the server not this one).
    FolderNoVault,
    /// iCloud Drive off or signed out, or (unsigned Mac build) no device used rs-pass's iCloud
    /// folder yet.
    IcloudUnavailable,
    /// Folder unreadable, rolled back or tampered, or the server refused; nothing merged.
    SyncFailed,
    /// Another vault of the account has this name.
    VaultNameTaken,
    /// This account is not (or no longer) a member of the shared vault.
    NotMember,
    /// Membership changes need the owner role.
    NotOwner,
    /// Viewers read but do not write.
    ReadOnly,
    /// The current device cannot prove the right to consume this HOTP counter.
    HotpUnavailable,
    /// The vault's creator cannot leave it.
    CannotLeave,
    /// The account was rekeyed on another device: join again with the new Secret Key.
    Rekeyed,
    /// Re-join needs the personal vault to sync through a folder or server.
    NotSynced,
    /// No other device of the vault answered (P2P).
    PeerUnreachable,
    /// Pairing refused, expired, or the codes did not match.
    PairingFailed,
    /// Another folder or server is attached: detach first.
    AlreadyAttached,
    /// Not `https://` (plain `http://` only for loopback), or has a query or fragment.
    InvalidServerUrl,
    /// Server unreachable or timed out.
    ServerUnreachable,
    /// Server needs a registration token to store a new vault (missing or wrong).
    RegistrationRequired,
    /// Another device revoked this one; it keeps its local copy.
    DeviceRevoked,
    /// The picked image holds no readable QR code with an `otpauth://` URI (PNG only).
    NoQrCode,
    /// Vault file or sync data written by a newer rs-pass: update the app.
    NewerFormat,
    /// `rs-pass-native-host` is not installed next to the app.
    HostMissing,
    /// Too many secret reads in a short time: re-enter the master password (`vault_reauth`).
    ReauthRequired,
    /// SSH agent socket or pipe could not be opened (in use, path too long).
    SshAgentUnavailable,
    /// Biometric unlock unavailable here or not enabled for this vault.
    BiometricUnavailable,
    /// Policy asks for the master password now (first unlock after start, every 14 days,
    /// after failed checks).
    BiometricPasswordRequired,
    /// The user dismissed the Touch ID / Windows Hello prompt.
    BiometricCancelled,
    /// Enrolled biometrics or Windows Hello changed: biometric unlock was turned off.
    BiometricInvalidated,
    /// Not recognized or OS error.
    BiometricFailed,
    HardwareKeyUnavailable,
    HardwareKeyManagerMissing,
    HardwareKeyDevice,
    HardwareKeyStale,
    HardwareKeyAlreadyEnrolled,
    HardwareKeyUnlock,
    /// No OS autofill provider on this platform (desktop).
    AutofillUnavailable,
    /// Quick Access shortcut taken by another app or refused by the OS (Wayland).
    ShortcutUnavailable,
    Internal,
    // Dev-secret file format, recipient keys or integrity check failed.
    SecretFileFailed,
    AttachmentLimit,
    // The joining device needs the public routing contact from the typed offer.
    PeerContactRequired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Type)]
pub struct CommandError {
    pub code: ErrorCode,
    /// Core error behind `code`, for [`Self::at`].
    #[serde(skip)]
    #[specta(skip)]
    cause: Option<Cause>,
    /// Stable code shared by the failure UI and log, e.g. `DESK-UNLOCK-VAULT-PASSWORD`.
    pub diagnostic: Option<String>,
}

pub type CommandResult<T> = Result<T, CommandError>;

impl CommandError {
    /// A validated platform category and status, never the OS error description.
    #[must_use]
    pub fn with_cause(code: ErrorCode, cause: Cause) -> Self {
        Self {
            code,
            cause: Some(cause),
            diagnostic: None,
        }
    }

    /// `code` caused by `error` (a core error carries no secret or path).
    pub fn caused(code: ErrorCode, error: &(dyn std::error::Error + 'static)) -> Self {
        Self {
            code,
            cause: Cause::of(error),
            diagnostic: None,
        }
    }

    /// Failure of a user-visible `step`: gets its error code, logged with it. Cause `APP`: the
    /// app's own check refused.
    #[must_use]
    pub fn at(self, step: Step) -> Self {
        if self.diagnostic.is_some() || self.code == ErrorCode::BiometricCancelled {
            return self;
        }
        let code = Code {
            component: if cfg!(mobile) {
                Component::Mobile
            } else {
                Component::Desktop
            },
            step,
            cause: self.cause.unwrap_or(Cause::new("APP")),
        };
        tracing::warn!(%code, kind = ?self.code, "failed");
        Self {
            diagnostic: Some(code.to_string()),
            ..self
        }
    }
}

/// `result` with [`CommandError::at`] applied.
pub fn at<T>(step: Step, result: CommandResult<T>) -> CommandResult<T> {
    result.map_err(|e| e.at(step))
}

/// Captures every failure of a command, including validation before its first blocking call.
pub async fn command<T>(
    step: Step,
    future: impl std::future::Future<Output = CommandResult<T>>,
) -> CommandResult<T> {
    at(step, future.await)
}

impl From<ErrorCode> for CommandError {
    fn from(code: ErrorCode) -> Self {
        Self {
            code,
            cause: None,
            diagnostic: None,
        }
    }
}

impl From<rs_pass_sync_p2p::Error> for CommandError {
    fn from(error: rs_pass_sync_p2p::Error) -> Self {
        rs_pass_vault::Error::from(error).into()
    }
}

impl From<rs_pass_vault::Error> for CommandError {
    fn from(error: rs_pass_vault::Error) -> Self {
        use rs_pass_vault::Error as E;
        let code = match error {
            E::Exists(_) | E::ItemExists(_) => ErrorCode::AlreadyInitialized,
            E::Unlock => ErrorCode::WrongPassword,
            E::NotFound(_)
            | E::RevisionNotFound { .. }
            | E::TravelHidden
            | E::Attachment(rs_pass_model::AttachmentError::Missing) => ErrorCode::NotFound,
            E::NotTrashed(_)
            | E::UrlMismatch
            | E::NotDeletable
            | E::HotpDestination
            | E::TravelSelection
            | E::ShareInvalid
            | E::Attachment(rs_pass_model::AttachmentError::Name) => ErrorCode::InvalidInput,
            E::Attachment(rs_pass_model::AttachmentError::Limit) | E::AttachmentRecordLimit => {
                ErrorCode::AttachmentLimit
            }
            E::Attachment(rs_pass_model::AttachmentError::Duplicate) => ErrorCode::FileExists,
            E::TravelActive => ErrorCode::TravelActive,
            E::NotAttached => ErrorCode::NotAttached,
            E::ShareServerRequired => ErrorCode::ShareServerRequired,
            E::ShareUnavailable => ErrorCode::ShareUnavailable,
            E::SharePassphrase => ErrorCode::SharePassphrase,
            E::ShareUnsupportedItem => ErrorCode::ShareUnsupportedItem,
            E::ShareSize => ErrorCode::ShareSize,
            E::FolderMismatch => ErrorCode::FolderMismatch,
            E::FolderVaults(_) => ErrorCode::FolderNoVault,
            E::AlreadyAttached => ErrorCode::AlreadyAttached,
            E::NotMember => ErrorCode::NotMember,
            E::NotOwner => ErrorCode::NotOwner,
            E::ReadOnly => ErrorCode::ReadOnly,
            E::HotpOtherDevice(_) | E::HotpAuthority | E::HotpBackup => ErrorCode::HotpUnavailable,
            E::Rekeyed => ErrorCode::Rekeyed,
            E::Revoked => ErrorCode::DeviceRevoked,
            E::NewerFormat => ErrorCode::NewerFormat,
            E::Sync(ref e) => sync_code(e),
            E::P2p(ref e) => p2p_code(e),
            E::Proto(_) => ErrorCode::SyncFailed,
            ref other => return internal(other),
        };
        Self::caused(code, &error)
    }
}

fn sync_code(error: &rs_pass_sync_client::Error) -> ErrorCode {
    use rs_pass_sync_client::Error as E;
    use rs_pass_sync_proto::server::ErrorCode as Server;
    match error {
        E::ServerUrl => ErrorCode::InvalidServerUrl,
        E::ShareLink => ErrorCode::InvalidInput,
        E::Http { .. } => ErrorCode::ServerUnreachable,
        E::Revoked => ErrorCode::DeviceRevoked,
        E::Server {
            code: Some(Server::RegistrationRequired),
            ..
        } => ErrorCode::RegistrationRequired,
        _ => ErrorCode::SyncFailed,
    }
}

fn p2p_code(error: &rs_pass_sync_p2p::Error) -> ErrorCode {
    use rs_pass_sync_p2p::Error as E;
    match error {
        E::Connect(_) | E::Start(_) => ErrorCode::PeerUnreachable,
        E::PeerContactRequired => ErrorCode::PeerContactRequired,
        E::Pairing(_) | E::Timeout | E::Protocol(_) => ErrorCode::PairingFailed,
        _ => ErrorCode::SyncFailed,
    }
}

impl From<rs_pass_generator::Error> for CommandError {
    fn from(error: rs_pass_generator::Error) -> Self {
        match error {
            rs_pass_generator::Error::Rules(_) => ErrorCode::InvalidInput.into(),
            other => internal(&other),
        }
    }
}

impl From<rs_pass_otp::Error> for CommandError {
    fn from(error: rs_pass_otp::Error) -> Self {
        match error {
            rs_pass_otp::Error::NoQrCode => ErrorCode::NoQrCode.into(),
            _ => ErrorCode::InvalidInput.into(),
        }
    }
}

impl From<rs_pass_crypto::Error> for CommandError {
    fn from(error: rs_pass_crypto::Error) -> Self {
        match error {
            rs_pass_crypto::Error::SecretKeyFormat => Self::caused(ErrorCode::InvalidInput, &error),
            other => internal(&other),
        }
    }
}

/// Logs the error's cause (never its message: other crates' messages may hold paths or URLs)
/// and hides details from the UI.
pub fn internal(error: &(dyn std::error::Error + 'static)) -> CommandError {
    let failed = CommandError::caused(ErrorCode::Internal, error);
    let cause = failed.cause.unwrap_or(Cause::new("OTHER"));
    tracing::error!(%cause, "internal error");
    failed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn main_path_failure_carries_the_core_cause_to_the_ui() {
        let unlock = CommandError::from(rs_pass_vault::Error::Unlock).at(Step::Unlock);
        assert_eq!(unlock.code, ErrorCode::WrongPassword);
        assert_eq!(
            unlock.diagnostic.as_deref(),
            Some("DESK-UNLOCK-VAULT-PASSWORD")
        );
        let own = CommandError::from(ErrorCode::PasswordRequired).at(Step::Export);
        assert_eq!(own.diagnostic.as_deref(), Some("DESK-EXPORT-APP"));
    }

    #[test]
    fn nested_command_boundary_keeps_the_first_code_and_logs_once() {
        let log = logged(|| {
            let result = tauri::async_runtime::block_on(command(Step::Export, async {
                Err::<(), _>(CommandError::from(rs_pass_vault::Error::Unlock).at(Step::Unlock))
            }));
            let error = result.unwrap_err();
            assert_eq!(error.code, ErrorCode::WrongPassword);
            let json = serde_json::to_value(error).expect("serialize");
            assert_eq!(json["diagnostic"], "DESK-UNLOCK-VAULT-PASSWORD");
            assert!(json.get("cause").is_none());
        });
        assert_eq!(
            log.matches("DESK-UNLOCK-VAULT-PASSWORD").count(),
            1,
            "{log}"
        );
        assert!(!log.contains("DESK-EXPORT"), "{log}");
    }

    #[test]
    fn cancelled_biometric_command_has_no_failure_code_or_log() {
        let log = logged(|| {
            let result = tauri::async_runtime::block_on(command(Step::Unlock, async {
                Err::<(), _>(ErrorCode::BiometricCancelled.into())
            }));
            let error = result.unwrap_err();
            assert_eq!(error.code, ErrorCode::BiometricCancelled);
            assert!(error.diagnostic.is_none());
        });
        assert!(log.is_empty(), "{log}");
    }

    /// Log lines of `f` at every level.
    fn logged(f: impl FnOnce()) -> String {
        #[derive(Clone)]
        struct Buffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("buffer").extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buffer = Buffer(std::sync::Arc::default());
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        let bytes = buffer.0.lock().expect("buffer").clone();
        String::from_utf8(bytes).expect("utf-8")
    }

    /// Messages of other crates may quote URLs (the opener's launcher command), paths or names.
    #[test]
    fn failures_log_their_cause_never_the_message() {
        #[derive(Debug)]
        struct Launcher;
        impl std::fmt::Display for Launcher {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(r#"Launcher ["xdg-open", "https://ledger.example/login"] failed"#)
            }
        }
        impl std::error::Error for Launcher {}
        let log = logged(|| {
            let _ = internal(&Launcher);
            let _ = CommandError::from(rs_pass_vault::Error::AmbiguousVault {
                name: "Cobalt Work".into(),
                ids: Vec::new(),
            });
            let exists = rs_pass_vault::Error::Exists("/home/u/cobalt.rspass".into());
            let _ = CommandError::from(exists).at(Step::Import);
        });
        assert!(
            log.contains("cause=OTHER") && log.contains("cause=VAULT-AMBIGUOUS"),
            "{log}"
        );
        assert!(log.contains("DESK-IMPORT-VAULT-EXISTS"), "{log}");
        for value in ["ledger.example", "Cobalt", "cobalt"] {
            assert!(!log.contains(value), "log holds {value:?}:\n{log}");
        }
    }

    #[test]
    fn sync_conversion_logs_one_code_and_excludes_transport_details() {
        const PRIVATE: &str = "private-sync.example/signed/session-token";
        let log = logged(|| {
            let protocol = rs_pass_sync_proto::Error::Format {
                what: "checkpoint",
                reason: PRIVATE.to_owned(),
            };
            let http = rs_pass_sync_client::Error::Http {
                op: "read checkpoint",
                reason: PRIVATE.to_owned(),
            };
            let codes = [
                CommandError::from(rs_pass_vault::Error::Proto(protocol)).at(Step::Sync),
                CommandError::from(rs_pass_vault::Error::Sync(http)).at(Step::Sync),
            ];
            assert_eq!(
                codes[0].diagnostic.as_deref(),
                Some("DESK-SYNC-PROTO-FORMAT")
            );
            assert_eq!(codes[1].diagnostic.as_deref(), Some("DESK-SYNC-SYNC-HTTP"));
        });
        assert_eq!(log.lines().count(), 2, "{log}");
        assert!(!log.contains(PRIVATE), "{log}");
    }

    #[test]
    fn platform_status_has_the_same_ui_and_log_code_and_cancellation_is_silent() {
        let mut shown = None;
        let log = logged(|| {
            let failure =
                CommandError::with_cause(ErrorCode::BiometricFailed, Cause::status("KC", -25308))
                    .at(Step::Unlock);
            shown = failure.diagnostic;
            let cancelled =
                CommandError::with_cause(ErrorCode::BiometricCancelled, Cause::status("KC", -128))
                    .at(Step::Unlock);
            assert!(cancelled.diagnostic.is_none());
        });
        assert_eq!(shown.as_deref(), Some("DESK-UNLOCK-KC-25308"));
        assert!(log.contains(shown.as_deref().expect("code")), "{log}");
        assert!(
            !log.contains("KC-128"),
            "cancelled prompt was logged: {log}"
        );
    }
}
