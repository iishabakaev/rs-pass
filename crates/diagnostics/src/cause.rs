//! Causes of the core crates' errors. Tokens are stable: the catalogue
//! (`docs/product/error-codes.md`) lists each one; a renamed variant keeps its token.

use std::error::Error;
use std::io;

use crate::Cause;

impl Cause {
    /// Cause of the first core error in `error`'s source chain; `None` when it holds none
    /// (an app's own message).
    #[must_use]
    pub fn of(error: &(dyn Error + 'static)) -> Option<Self> {
        let mut fallback = None;
        let mut next = Some(error);
        while let Some(e) = next {
            if let Some(vault) = e.downcast_ref::<rs_pass_vault::Error>() {
                match self::vault(vault) {
                    Some(cause) => return Some(cause),
                    None => fallback = fallback.or(Some(Self::new("VAULT"))),
                }
            } else if let Some(cause) = other(e) {
                return Some(cause);
            }
            next = e.source();
        }
        fallback
    }
}

fn other(e: &(dyn Error + 'static)) -> Option<Cause> {
    if let Some(e) = e.downcast_ref::<rs_pass_sync_client::Error>() {
        return Some(sync(e));
    }
    if let Some(e) = e.downcast_ref::<rs_pass_sync_proto::Error>() {
        return Some(proto(e));
    }
    if let Some(e) = e.downcast_ref::<rs_pass_sync_p2p::Error>() {
        return Some(p2p(e));
    }
    if let Some(e) = e.downcast_ref::<rs_pass_import_export::Error>() {
        return Some(file(e));
    }
    if let Some(e) = e.downcast_ref::<rs_pass_crypto::Error>() {
        return Some(crypto(e));
    }
    if let Some(e) = e.downcast_ref::<rs_pass_model::Error>() {
        return Some(model(e));
    }
    if let Some(e) = e.downcast_ref::<rusqlite::Error>() {
        return Some(db(e));
    }
    e.downcast_ref::<io::Error>().map(self::io)
}

/// `None` for a variant that only wraps another error (P2P): the chain goes on.
fn vault(e: &rs_pass_vault::Error) -> Option<Cause> {
    use rs_pass_vault::Error as E;
    let reason = match e {
        E::Exists(_) => "EXISTS",
        E::Format => "FORMAT",
        E::NewerFormat => "NEWER",
        E::Unlock => "PASSWORD",
        E::TravelHidden => "TRAVELHIDDEN",
        E::TravelActive => "TRAVELACTIVE",
        E::TravelSelection => "TRAVELSELECTION",
        E::NotFound(_) | E::RevisionNotFound { .. } => "NOTFOUND",
        E::NotTrashed(_) => "NOTTRASHED",
        E::Integrity(_) => "INTEGRITY",
        E::KeyStore(_) => "KEYSTORE",
        E::Rollback { .. } => "ROLLBACK",
        E::Revoked => "REVOKED",
        E::KeyEpochConflict => "EPOCH",
        E::CannotRevoke(_) => "NOREVOKE",
        E::NotAttached => "DETACHED",
        E::ShareServerRequired => "SHARESERVER",
        E::ShareInvalid => "SHAREINVALID",
        E::ShareUnavailable => "SHAREUNAVAILABLE",
        E::SharePassphrase => "SHAREPASSPHRASE",
        E::ShareUnsupportedItem => "SHAREITEM",
        E::ShareSize => "SHARESIZE",
        E::AlreadyAttached => "ATTACHED",
        E::FolderMismatch => "MISMATCH",
        E::NotMember => "NOTMEMBER",
        E::NotOwner => "NOTOWNER",
        E::Rekeyed => "REKEYED",
        E::UrlMismatch => "URL",
        E::ReadOnly => "READONLY",
        E::HotpOtherDevice(_) => "HOTPDEVICE",
        E::HotpAuthority => "HOTPAUTHORITY",
        E::HotpBackup => "HOTPBACKUP",
        E::HotpDestination => "HOTPDESTINATION",
        E::TooLarge(_) => "TOOLARGE",
        E::NotDeletable => "NODELETE",
        E::ItemExists(_) => "ITEMEXISTS",
        E::FolderVaults(_) => "FOLDERVAULTS",
        E::AmbiguousVault { .. } => "AMBIGUOUS",
        E::Sync(e) => return Some(sync(e)),
        E::Proto(e) => return Some(proto(e)),
        E::Crypto(e) => return Some(crypto(e)),
        E::Model(e) => return Some(model(e)),
        E::Storage(e) => return Some(db(e)),
        E::Io { source, .. } => return Some(io(source)),
        _ => return None,
    };
    Some(Cause::named("VAULT", reason))
}

fn sync(e: &rs_pass_sync_client::Error) -> Cause {
    use rs_pass_sync_client::Error as E;
    let reason = match e {
        E::Io { source, .. } => return io(source),
        E::Server { status, code, .. } => return server(*status, *code),
        E::Proto(e) => return proto(e),
        E::Diverged { .. } => "DIVERGED",
        E::JoinExists => "JOINEXISTS",
        E::RetentionChanged => "RETENTIONCHANGED",
        E::ServerUrl => "URL",
        E::ShareLink => "SHARELINK",
        E::TlsSetup => "TLS",
        E::Http { .. } => "HTTP",
        E::Unauthorized => "UNAUTHORIZED",
        E::Revoked => "REVOKED",
        E::ServerDiverged(_) => "SERVERDIVERGED",
        E::Peer { .. } => "PEER",
        E::Watch(_) => "WATCH",
        _ => return Cause::new("SYNC"),
    };
    Cause::named("SYNC", reason)
}

/// The server's error code (`SRV-…`), else the HTTP status.
fn server(status: u16, code: Option<rs_pass_sync_proto::server::ErrorCode>) -> Cause {
    use rs_pass_sync_proto::server::ErrorCode as C;
    let Some(code) = code else {
        return Cause::status("HTTP", i64::from(status));
    };
    let reason = match code {
        C::Invalid => "INVALID",
        C::NotFound => "NOTFOUND",
        C::Unauthorized => "UNAUTHORIZED",
        C::Forbidden => "FORBIDDEN",
        C::Revoked => "REVOKED",
        C::Diverged => "DIVERGED",
        C::JoinConflict => "JOINCONFLICT",
        C::RegistrationRequired => "REGISTRATION",
        C::Quota => "QUOTA",
        C::TooLarge => "TOOLARGE",
        C::RateLimited => "RATELIMITED",
        C::Internal => "INTERNAL",
        _ => return Cause::status("HTTP", i64::from(status)),
    };
    Cause::named("SRV", reason)
}

fn proto(e: &rs_pass_sync_proto::Error) -> Cause {
    use rs_pass_sync_proto::Error as E;
    let reason = match e {
        E::Crypto(e) => return crypto(e),
        E::Model(e) => return model(e),
        E::Format { .. } => "FORMAT",
        E::ItemMismatch => "ITEMMISMATCH",
        E::Signature => "SIGNATURE",
        E::Rollback => "ROLLBACK",
        E::Pruned(_) => "PRUNED",
        E::Fork => "FORK",
        E::NewerFormat(_) => "NEWER",
        _ => return Cause::new("PROTO"),
    };
    Cause::named("PROTO", reason)
}

fn p2p(e: &rs_pass_sync_p2p::Error) -> Cause {
    use rs_pass_sync_p2p::Error as E;
    let reason = match e {
        E::Proto(e) => return proto(e),
        E::Crypto(e) => return crypto(e),
        E::Start(_) => "START",
        E::Connect(_) => "CONNECT",
        E::Protocol(_) => "PROTOCOL",
        E::Pairing(_) => "PAIRING",
        E::PeerContactRequired => "PEER_CONTACT_REQUIRED",
        E::Timeout => "TIMEOUT",
        _ => return Cause::new("P2P"),
    };
    Cause::named("P2P", reason)
}

fn file(e: &rs_pass_import_export::Error) -> Cause {
    use rs_pass_import_export::Error as E;
    let reason = match e {
        E::Crypto(e) => return crypto(e),
        E::Model(e) => return model(e),
        E::Parse { .. } => "PARSE",
        E::Unsupported { .. } => "UNSUPPORTED",
        E::PasswordRequired(_) => "NEEDPASSWORD",
        E::WrongPassword => "PASSWORD",
        E::KdfLimit(_) => "KDF",
        _ => return Cause::new("FILE"),
    };
    Cause::named("FILE", reason)
}

fn crypto(e: &rs_pass_crypto::Error) -> Cause {
    use rs_pass_crypto::Error as E;
    let reason = match e {
        E::Decrypt => "DECRYPT",
        E::Format => "FORMAT",
        E::SecretKeyFormat => "SECRETKEY",
        E::PublicKey => "PUBKEY",
        E::Signature => "SIGNATURE",
        E::Rng => "RNG",
        E::Kdf => "KDF",
        E::Encrypt => "ENCRYPT",
        _ => return Cause::new("CRYPTO"),
    };
    Cause::named("CRYPTO", reason)
}

fn model(e: &rs_pass_model::Error) -> Cause {
    use rs_pass_model::Error as E;
    let reason = match e {
        E::Decode { .. } => "DECODE",
        E::Encode { .. } => "ENCODE",
        E::TierMismatch => "TIER",
        E::UnknownField { .. } => "FIELD",
        E::FieldType { .. } => "FIELDTYPE",
        _ => return Cause::new("MODEL"),
    };
    Cause::named("MODEL", reason)
}

/// `SQLite` primary result code (`DB-5`: busy, `DB-11`: corrupt).
fn db(e: &rusqlite::Error) -> Cause {
    match e {
        rusqlite::Error::SqliteFailure(e, _) => {
            Cause::status("DB", i64::from(e.extended_code & 0xff))
        }
        _ => Cause::new("DB"),
    }
}

fn io(e: &io::Error) -> Cause {
    use io::ErrorKind as K;
    let reason = match e.kind() {
        K::NotFound => "NOTFOUND",
        K::PermissionDenied => "DENIED",
        K::AlreadyExists => "EXISTS",
        K::StorageFull => "FULL",
        K::ReadOnlyFilesystem => "READONLY",
        K::ResourceBusy => "BUSY",
        K::TimedOut => "TIMEOUT",
        K::InvalidData => "INVALID",
        _ => {
            return e
                .raw_os_error()
                .map_or(Cause::new("IO"), |n| Cause::status("IO", i64::from(n)));
        }
    };
    Cause::named("IO", reason)
}
