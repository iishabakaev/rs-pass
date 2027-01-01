//! Local membership and lifecycle outcomes without member, key or signed-log data.

use crate::{Error, Result};

pub(crate) fn run<T>(operation: &'static str, action: impl FnOnce() -> Result<T>) -> Result<T> {
    tracing::debug!(operation, "membership operation started");
    let result = action();
    match &result {
        Ok(_) => tracing::debug!(operation, "membership operation succeeded"),
        Err(error) => tracing::warn!(
            operation,
            cause = cause(error),
            "membership operation failed"
        ),
    }
    result
}

pub(crate) fn cause(error: &Error) -> &'static str {
    match error {
        Error::Exists(_) => "exists",
        Error::Attachment(_) => "invalid_attachment",
        Error::AttachmentRecordLimit => "attachment_limit",
        Error::Format => "format",
        Error::NewerFormat => "newer_format",
        Error::Unlock => "unlock",
        Error::TravelHidden => "travel_hidden",
        Error::TravelActive => "travel_active",
        Error::TravelSelection => "travel_selection",
        Error::NotFound(_) => "not_found",
        Error::NoHotp => "no_hotp",
        Error::HotpOtherDevice(_) => "hotp_other_device",
        Error::HotpAuthority => "hotp_authority",
        Error::HotpBackup => "hotp_backup",
        Error::HotpDestination => "hotp_destination",
        Error::EditConflict => "edit_conflict",
        Error::RevisionNotFound { .. } => "revision_not_found",
        Error::NotTrashed(_) => "not_trashed",
        Error::Integrity(_) => "integrity",
        Error::KeyStore(_) => "key_store",
        Error::Rollback { .. } => "rollback",
        Error::Revoked => "revoked",
        Error::KeyEpochConflict => "key_epoch_conflict",
        Error::CannotRevoke(_) => "cannot_revoke",
        Error::NotAttached => "not_attached",
        Error::ShareServerRequired => "share_server_required",
        Error::ShareInvalid => "share_invalid",
        Error::ShareUnavailable => "share_unavailable",
        Error::SharePassphrase => "share_passphrase",
        Error::ShareUnsupportedItem => "share_item",
        Error::ShareSize => "share_size",
        Error::AlreadyAttached => "already_attached",
        Error::FolderMismatch => "folder_mismatch",
        Error::NotMember => "not_member",
        Error::NotOwner => "not_owner",
        Error::Rekeyed => "rekeyed",
        Error::UrlMismatch => "url_mismatch",
        Error::ReadOnly => "read_only",
        Error::TooLarge(_) => "too_large",
        Error::NotDeletable => "not_deletable",
        Error::ItemExists(_) => "item_exists",
        Error::FolderVaults(_) => "folder_vaults",
        Error::AmbiguousVault { .. } => "ambiguous_vault",
        Error::Sync(_) => "sync",
        Error::Proto(_) => "proto",
        #[cfg(feature = "p2p")]
        Error::P2p(_) => "p2p",
        Error::Crypto(_) => "crypto",
        Error::Model(_) => "model",
        Error::Otp(_) => "otp",
        Error::Storage(_) => "storage",
        Error::Io { .. } => "io",
    }
}
