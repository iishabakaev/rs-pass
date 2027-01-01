//! Local vault: one SQLite file of signed, sync-shaped [`rs_pass_model::Record`]s.
//! Schema and record rules: `docs/tech/sync.md` § Local store.

mod account;
mod activity;
mod admin;
mod attachment;
mod audit;
mod backup;
mod batch;
mod devkeys;
mod dismiss;
mod duplicate;
mod generator_history;
pub mod guard;
mod header;
mod history;
mod hotp;
mod identical;
mod import;
mod import_preview;
mod index;
mod keystore;
mod kit;
mod last_used;
mod local;
mod local_v2;
mod location;
mod locked;
mod members;
#[cfg(feature = "p2p")]
mod p2p;
mod parallel;
mod passkey;
mod quicktype;
mod record;
mod recreate;
mod reference;
mod rekey;
mod reset;
mod rollback;
mod save_login;
mod service;
mod session;
mod settings;
pub mod sharing;
mod store;
pub(crate) mod sync;
mod times;
mod transfer;
mod trash;
pub mod travel;
mod unlock_policy;
pub mod yubikey;

use std::path::PathBuf;

use rs_pass_model::{DeviceId, Hlc, Item, ItemId, VaultId};

pub use account::{VaultFile, find_vault_in, vault_path_in, vaults_in};
pub use activity::{ActivityAction, ActivityEntry, ActivityRow, ActivitySource};
pub use admin::{AdminOperation, PreparedAdminChange};
pub use audit::{AuditRecord, Reader};
pub use backup::{backup, before_restore, restore};
pub use batch::BatchOp;
pub use generator_history::{GENERATOR_HISTORY_MAX, GeneratedEntry};
pub use hotp::{CustomHotpField, SelectedHotpField};
pub use import::ImportReport;
pub use import_preview::{DuplicateReason, ImportDuplicate, ImportPreview};
#[cfg(feature = "test-util")]
pub use keystore::MemorySecretKeyStore;
#[cfg(feature = "os-keyring")]
pub use keystore::OsKeyring;
pub use keystore::{FileSecretKeyStore, SecretKeyStore};
pub use kit::{EmergencyKit, EmergencyKitV2, RootPinV2};
pub use last_used::LAST_USED_MAX;
pub use local_v2::LocalVaultV2;
pub use location::{default_data_dir, default_key_dir, default_path};
pub use locked::{LockedVault, remove_all_locked_indexes, remove_locked_index};
pub use members::MemberInfo;
#[cfg(feature = "p2p")]
pub use p2p::{
    AccountPairing, P2pFetched, P2pRound, P2pSettings, PairedCertificate, PairingVault, VaultSource,
};
pub use parallel::{VAULTS_AT_ONCE, each_vault};
pub use quicktype::{CodeIdentity, QuickTypeIdentity};
pub use recreate::Recreated;
pub use rekey::{
    NotRekeyed, PreparedRekey, RekeyStage, Rekeyed, SwitchedVault, account_vaults, rekey_account,
};
pub use reset::set_aside;
pub use rs_pass_sync_client::AccountLookup;
#[cfg(feature = "p2p")]
pub use rs_pass_sync_p2p::{Joining, Node, PeerAddr, join_invitation, join_offer};
pub use rs_pass_sync_proto::membership::{MemberKey, Role};
pub use save_login::{LoginElsewhere, LoginMatch, check_login, login_elsewhere, new_login};
pub use service::ServiceAccount;
pub use session::Vault;
pub use settings::Settings;
pub use store::Profile as VaultProfile;
pub use sync::shared::{folder_vault_id, folder_vaults};
pub use sync::{
    DeviceInfo, SyncConflict, SyncFetched, SyncMethod, SyncReport, SyncRound, SyncServerTransport,
    SyncTarget,
};
pub use times::ItemTimes;
pub use unlock_policy::{
    MAX_FAILURES, PolicyState, REMINDER_DAYS, UNUSED_FOR_MS, UnlockPolicy, VaultPolicy,
};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error(transparent)]
    Attachment(#[from] rs_pass_model::AttachmentError),
    #[error("item with attachments exceeds the sync record limit")]
    AttachmentRecordLimit,
    /// Message without the path: errors reach logs (`docs/tech/diagnostics.md`).
    #[error("vault file already exists")]
    Exists(PathBuf),
    #[error("not a vault or unsupported format version")]
    Format,
    /// Vault file, log, join file or record written by a newer rs-pass.
    #[error("made by a newer version of rs-pass: update rs-pass to open it")]
    NewerFormat,
    /// Wrong password or Secret Key; deliberately not distinguished.
    #[error("wrong password or Secret Key")]
    Unlock,
    #[error("vault is unavailable in travel mode")]
    TravelHidden,
    #[error("end travel mode before changing this account or starting another trip")]
    TravelActive,
    #[error("select at least one available vault from this account")]
    TravelSelection,
    #[error("item not found: {0}")]
    NotFound(ItemId),
    #[error("item changed while editing, read the current version and try again")]
    EditConflict,
    /// The requested HOTP source is missing, ambiguous or not an OTP field.
    #[error("item has no unambiguous matching HOTP field")]
    NoHotp,
    #[error(
        "HOTP authority belongs to another device ({0}); transfer it there and sync this device"
    )]
    HotpOtherDevice(DeviceId),
    #[error("cannot verify this item's HOTP authority")]
    HotpAuthority,
    #[error("HOTP generation and transfer are disabled in vault backups and restored files")]
    HotpBackup,
    #[error("HOTP transfer requires another known, active device with write access")]
    HotpDestination,
    /// The item exists; the revision does not.
    #[error("no revision {}.{} of item {item}", revision.wall_ms(), revision.counter())]
    RevisionNotFound { item: ItemId, revision: Hlc },
    #[error("item is not in trash: {0}")]
    NotTrashed(ItemId),
    /// Record signature, device certificate or ciphertext failed verification.
    #[error("record of item {0} failed verification")]
    Integrity(ItemId),
    /// Secret Key store failure. Message never contains key material.
    #[error("Secret Key store: {0}")]
    KeyStore(String),
    /// The vault file is older than this device last saw: restored backup or tampering.
    /// Recover with `guard_rollback(store, true)`, then sync.
    #[error("vault file is older than this device last saw (newest record {}, expected at least {}); restored backup or tampering", crate::rollback::show(*found), crate::rollback::show(*stored))]
    Rollback { stored: Hlc, found: Hlc },
    /// This device was revoked by another device of the vault; it no longer syncs.
    #[error("this device was revoked; it keeps its local copy but no longer syncs")]
    Revoked,
    /// Another device rotated the vault keys at the same time; sync again after it settles,
    /// then revoke from one device only.
    #[error("vault keys were rotated concurrently on another device")]
    KeyEpochConflict,
    /// Revoking this device itself, or a device the vault does not know.
    #[error("cannot revoke device {0}")]
    CannotRevoke(DeviceId),
    /// `sync_now` before `sync_attach` / `sync_attach_server`.
    #[error("vault is not attached to a sync folder or server")]
    NotAttached,
    #[error("attach this vault to a sync server to manage snapshot shares")]
    ShareServerRequired,
    #[error("invalid snapshot share options, link or data")]
    ShareInvalid,
    #[error("the share is unavailable or the waiting period has not elapsed")]
    ShareUnavailable,
    #[error("a passphrase is required to open the share")]
    SharePassphrase,
    #[error("the item cannot be shared as a snapshot")]
    ShareUnsupportedItem,
    #[error("the share exceeds the maximum snapshot size")]
    ShareSize,
    /// Attaching while another folder or server is attached: one transport per vault;
    /// `sync_detach` first.
    #[error("vault already syncs through another folder or server")]
    AlreadyAttached,
    /// The folder's or server's join file belongs to other keys than this vault.
    #[error("sync folder or server holds a different vault")]
    FolderMismatch,
    /// This account is not (or no longer) a member of the shared vault.
    #[error("not a member of this vault (never added, or removed)")]
    NotMember,
    /// Membership changes need the owner role.
    #[error("only owners can change members")]
    NotOwner,
    /// This account was rekeyed on another device: join again with the new Secret Key.
    #[error("this account was rekeyed on another device; join again with the new Secret Key")]
    Rekeyed,
    /// The login does not match the site it was submitted on.
    #[error("login does not match this site")]
    UrlMismatch,
    /// Viewers read but do not write.
    #[error("this vault is read-only for you (viewer)")]
    ReadOnly,
    /// A device-local blob above 32 KiB.
    #[error("local blob too large: {0} bytes")]
    TooLarge(usize),
    /// Only further vaults of the data dir (`vaults/<id>.rspass`) are deleted from a device;
    /// never the personal vault.
    #[error("only vaults in the data dir's vaults/ folder can be deleted (not the personal vault)")]
    NotDeletable,
    /// Moving an item into a vault that already has that id.
    #[error("item already in the target vault: {0}")]
    ItemExists(ItemId),
    /// Join: no vault in the folder (or not this one on the server), or several (pass the
    /// vault directory).
    #[error("sync folder or server holds {0} matching vaults; expected exactly one")]
    FolderVaults(usize),
    /// Several vaults in the data dir have the queried local name; select one by id prefix.
    /// Message without the name (logs); the CLI names it.
    #[error("{} vaults have this name", ids.len())]
    AmbiguousVault { name: String, ids: Vec<VaultId> },
    #[error("sync: {0}")]
    Sync(rs_pass_sync_client::Error),
    #[error("sync protocol: {0}")]
    Proto(rs_pass_sync_proto::Error),
    #[cfg(feature = "p2p")]
    #[error("p2p: {0}")]
    P2p(#[from] rs_pass_sync_p2p::Error),
    #[error(transparent)]
    Crypto(#[from] rs_pass_crypto::Error),
    #[error(transparent)]
    Model(#[from] rs_pass_model::Error),
    #[error(transparent)]
    Otp(#[from] rs_pass_otp::Error),
    #[error("storage: {0}")]
    Storage(#[from] rusqlite::Error),
    /// File system error outside the vault database; message names the operation.
    #[error("{op} failed: {source}")]
    Io {
        op: &'static str,
        #[source]
        source: std::io::Error,
    },
}

pub type Result<T, E = Error> = core::result::Result<T, E>;

impl From<rs_pass_sync_client::Error> for Error {
    fn from(e: rs_pass_sync_client::Error) -> Self {
        match e {
            rs_pass_sync_client::Error::Proto(e) => e.into(),
            e => Self::Sync(e),
        }
    }
}

impl From<rs_pass_sync_proto::Error> for Error {
    fn from(e: rs_pass_sync_proto::Error) -> Self {
        match e {
            rs_pass_sync_proto::Error::NewerFormat(_) => Self::NewerFormat,
            e => Self::Proto(e),
        }
    }
}

/// Earlier version of an item, newest first in [`Vault::history`].
#[derive(Debug, Clone)]
pub struct Revision {
    pub hlc: Hlc,
    pub device: DeviceId,
    pub item: Item,
}

/// Search scope for [`Vault::list`] and [`Vault::search`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Scope {
    #[default]
    Active,
    Trash,
    All,
}
