//! Persistence: SQLite (default) or Postgres (feature `postgres`), one API for the routes.
//! Ids are 16-byte blobs, hashes 32 bytes; nonces and tokens are stored as SHA-256 only.
//! Vault usage against the quota = `vaults.bytes` (stored frames) + current join file size.

pub(crate) mod admin;
pub(crate) mod diagnostics;
#[cfg(feature = "postgres")]
mod postgres;
mod sqlite;

// One database snapshot for the vault counter and its device heads, including empty vaults.
const HEADS_SQL: &str = "SELECT v.vault_seq, d.device_id, d.head_seq, d.head_hash
    FROM vaults v LEFT JOIN devices d ON d.vault_id = v.id AND d.head_seq > 0
    WHERE v.id = $1 ORDER BY d.device_id";

use anyhow::bail;
use rs_pass_model::{DeviceId, ItemId, VaultId};
use rs_pass_sync_proto::server::{AuditEntry, Head, Heads};

#[derive(Debug)]
pub(crate) enum ActivityWrite {
    Latest(i64),
    Conflict,
}

impl ActivityWrite {
    fn replay(old: Option<(i64, Vec<u8>)>, version: i64, bytes: &[u8]) -> Option<Self> {
        let (old_version, old_bytes) = old?;
        if old_version == version && old_bytes != bytes {
            return Some(Self::Conflict);
        }
        (old_version >= version).then_some(Self::Latest(old_version))
    }
}

impl Store {
    pub(crate) async fn human_activity(
        &self,
        vault: VaultId,
        device: DeviceId,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        match self {
            Self::Sqlite(db) => db.human_activity(vault, device).await,
            #[cfg(feature = "postgres")]
            Self::Postgres(db) => db.human_activity(vault, device).await,
        }
    }

    pub(crate) async fn write_human_activity(
        &self,
        vault: VaultId,
        device: DeviceId,
        join_version: u64,
        version: i64,
        packet: Vec<u8>,
    ) -> anyhow::Result<ActivityWrite> {
        match self {
            Self::Sqlite(db) => {
                db.write_human_activity(vault, device, join_version, version, packet)
                    .await
            }
            #[cfg(feature = "postgres")]
            Self::Postgres(db) => {
                db.write_human_activity(vault, device, join_version, version, packet)
                    .await
            }
        }
    }
}

/// Stored join file, its replace counter and the membership trust anchor.
#[derive(Debug, Clone)]
pub(crate) struct StoredJoin {
    pub(crate) bytes: Vec<u8>,
    pub(crate) version: u64,
    /// Creator's genesis key (`docs/tech/sharing.md` § Fold); `None` without entries.
    pub(crate) anchor: Option<[u8; 32]>,
}

/// Known device: certificate accepted at first login, newest stored frame.
#[derive(Debug, Clone)]
pub(crate) struct DeviceRow {
    pub(crate) cert: Vec<u8>,
    pub(crate) head: Head,
}

/// Counters from one database snapshot, using the same rows as quota enforcement.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StoredUsage {
    pub(crate) bytes: u64,
    pub(crate) devices: u64,
    pub(crate) quota_bytes: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CreateVault {
    Created,
    Exists,
    Limit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplaceJoin {
    Replaced,
    /// Another replace came first.
    Conflict,
    Quota,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RegisterDevice {
    Registered,
    /// Another login stored a certificate first.
    Exists(Vec<u8>),
    Limit,
}

/// One verified raw frame and the item id of its record (`None`: another payload).
#[derive(Debug)]
pub(crate) struct NewFrame {
    pub(crate) bytes: Vec<u8>,
    pub(crate) item: Option<ItemId>,
}

impl NewFrame {
    /// `frames.item_id`: 16 bytes, empty for other payloads (NULL = stored before migration
    /// 0004, unknown).
    fn item_column(&self) -> &[u8] {
        self.item.as_ref().map_or(&[], |id| id.as_bytes())
    }
}

/// Device forwarding the original signed log and certificate checked during verification.
#[derive(Debug, Clone)]
pub(crate) struct MirrorAuthor {
    pub(crate) sender: DeviceId,
    pub(crate) certificate: Vec<u8>,
    pub(crate) device_limit: u32,
}

impl MirrorAuthor {
    pub(crate) fn matches_certificate(&self, bytes: &[u8]) -> bool {
        use rs_pass_sync_proto::DeviceCert;

        bytes == self.certificate
            || DeviceCert::from_cbor(bytes)
                .and_then(|cert| cert.to_cbor())
                .is_ok_and(|encoded| encoded == self.certificate)
    }

    fn registration_failure(&self, result: RegisterDevice) -> Option<Appended> {
        match result {
            RegisterDevice::Limit => Some(Appended::Quota),
            RegisterDevice::Exists(cert) if !self.matches_certificate(&cert) => {
                Some(Appended::Forbidden)
            }
            RegisterDevice::Exists(_) | RegisterDevice::Registered => None,
        }
    }
}

/// Verified frames to append after `expected`, valid while the join file is unchanged.
#[derive(Debug)]
pub(crate) struct Append {
    pub(crate) mirror: Option<MirrorAuthor>,
    pub(crate) vault: VaultId,
    pub(crate) device: DeviceId,
    pub(crate) expected: Head,
    pub(crate) join_version: u64,
    /// Seq `expected.seq + 1` onwards.
    pub(crate) frames: Vec<NewFrame>,
    pub(crate) head: Head,
    /// Configured fallback when neither vault override nor saved default exists.
    pub(crate) quota: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Appended {
    Done,
    Forbidden,
    Diverged(Head),
    JoinChanged,
    Quota,
}

/// Frames after a seq, for one log read.
#[derive(Debug)]
pub(crate) struct Chunk {
    pub(crate) head: Head,
    pub(crate) base: Option<Head>,
    /// Frame 1, when reading after seq > 0.
    pub(crate) first: Vec<u8>,
    pub(crate) frames: Vec<u8>,
    /// Seq of the last frame in `frames`.
    pub(crate) until: u64,
    /// Item ids of the record frames in `frames` (repeats kept); `None` if a frame predates
    /// migration 0004 (the audit decodes the frames instead).
    pub(crate) items: Option<Vec<ItemId>>,
}

/// Collects frames until `max` bytes; always takes the first one.
#[derive(Debug)]
struct ChunkFill {
    frames: Vec<u8>,
    max: usize,
    until: u64,
    items: Option<Vec<ItemId>>,
}

impl ChunkFill {
    fn new(max: usize) -> Self {
        Self {
            frames: Vec::new(),
            max,
            until: 0,
            items: Some(Vec::new()),
        }
    }

    /// False once `frame` would exceed the limit (frame not taken). `item`: `frames.item_id`.
    fn take(&mut self, seq: u64, frame: &[u8], item: Option<&[u8]>) -> bool {
        if !self.frames.is_empty() && self.frames.len() + frame.len() > self.max {
            return false;
        }
        self.frames.extend_from_slice(frame);
        self.until = seq;
        match item {
            Some([]) => {}
            Some(bytes) => match (<[u8; 16]>::try_from(bytes), &mut self.items) {
                (Ok(id), Some(items)) => items.push(ItemId::from_bytes(id)),
                (Ok(_), None) => {}
                (Err(_), _) => self.items = None,
            },
            None => self.items = None,
        }
        true
    }

    fn chunk(self, head: Head, first: Vec<u8>, base: Option<Head>) -> Chunk {
        Chunk {
            head,
            base,
            first,
            frames: self.frames,
            until: self.until,
            items: self.items,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Prune {
    pub(crate) vault: VaultId,
    pub(crate) device: DeviceId,
    pub(crate) join_version: u64,
    /// Includes devices enrolled before they publish their certificate frame.
    pub(crate) enrolled: Vec<(DeviceId, Vec<u8>)>,
    pub(crate) cut: Head,
    pub(crate) expected: Head,
    pub(crate) coverage: std::collections::BTreeMap<DeviceId, Head>,
    pub(crate) proof: Vec<u8>,
}

impl Prune {
    fn covers(&self, device: &DeviceId, base: Head) -> bool {
        self.coverage
            .get(device)
            .is_some_and(|cut| cut.seq > base.seq || *cut == base)
    }
}

#[derive(Debug)]
pub(crate) struct SeedLog {
    pub(crate) vault: VaultId,
    pub(crate) device: DeviceId,
    pub(crate) join_version: u64,
    pub(crate) cert: Vec<u8>,
    pub(crate) first: Vec<u8>,
    pub(crate) first_cursor: Head,
    pub(crate) base: Head,
    pub(crate) proof: Vec<u8>,
    pub(crate) coverage: std::collections::BTreeMap<DeviceId, Head>,
    pub(crate) device_limit: u32,
    pub(crate) quota: u64,
}

impl SeedLog {
    fn covers(&self, device: &DeviceId, base: Head) -> bool {
        self.coverage
            .get(device)
            .is_some_and(|cut| cut.seq > base.seq || *cut == base)
    }
}

/// Database behind the server.
#[derive(Debug, Clone)]
pub(crate) enum Store {
    Sqlite(sqlite::Sqlite),
    #[cfg(feature = "postgres")]
    Postgres(postgres::Postgres),
}

macro_rules! dispatch {
    ($self:ident, $s:ident => $call:expr) => {
        match $self {
            Store::Sqlite($s) => $call.await,
            #[cfg(feature = "postgres")]
            Store::Postgres($s) => $call.await,
        }
    };
}

pub(crate) mod sharing;

impl Store {
    /// Registered devices, ordered by id, at most 101 for a 100-device admin page.
    pub(crate) async fn admin_devices(
        &self,
        vault: VaultId,
        after: Option<DeviceId>,
    ) -> anyhow::Result<Option<Vec<admin::AdminDevice>>> {
        dispatch!(self, s => s.admin_devices(vault, after))
    }

    /// Change only the existing registration's relay-local access restriction.
    pub(crate) async fn set_device_blocked(
        &self,
        vault: VaultId,
        device: DeviceId,
        blocked: bool,
    ) -> anyhow::Result<bool> {
        dispatch!(self, s => s.set_device_blocked(vault, device, blocked))
    }

    /// Uncached relay restriction; independent of membership and signed revocation.
    pub(crate) async fn device_blocked(
        &self,
        vault: VaultId,
        device: DeviceId,
    ) -> anyhow::Result<bool> {
        dispatch!(self, s => s.device_blocked(vault, device))
    }

    pub(crate) async fn storage_default(&self) -> anyhow::Result<Option<u64>> {
        dispatch!(self, s => s.storage_default())
    }

    pub(crate) async fn set_storage_default(&self, quota: Option<u64>) -> anyhow::Result<()> {
        dispatch!(self, s => s.set_storage_default(quota))
    }

    pub(crate) async fn device_limit(&self) -> anyhow::Result<Option<u32>> {
        dispatch!(self, s => s.device_limit())
    }

    pub(crate) async fn set_device_limit(&self, limit: Option<u32>) -> anyhow::Result<()> {
        dispatch!(self, s => s.set_device_limit(limit))
    }

    pub(crate) async fn vault_limit(&self) -> anyhow::Result<Option<u64>> {
        dispatch!(self, s => s.vault_limit())
    }

    pub(crate) async fn set_vault_limit(&self, limit: Option<u64>) -> anyhow::Result<()> {
        dispatch!(self, s => s.set_vault_limit(limit))
    }

    pub(crate) async fn registration(&self) -> anyhow::Result<crate::registration::Registration> {
        dispatch!(self, s => s.registration())
    }

    pub(crate) async fn set_registration(
        &self,
        policy: crate::registration::Registration,
    ) -> anyhow::Result<()> {
        dispatch!(self, s => s.set_registration(policy))
    }

    /// Persist an existing vault's byte quota override; `None` restores the server default.
    pub(crate) async fn set_quota(
        &self,
        vault: VaultId,
        bytes: Option<u64>,
    ) -> anyhow::Result<bool> {
        dispatch!(self, s => s.set_quota(vault, bytes))
    }

    /// Delete an existing vault's stored sessions. New sign-ins remain allowed.
    pub(crate) async fn revoke_sessions(&self, vault: VaultId) -> anyhow::Result<bool> {
        dispatch!(self, s => s.revoke_sessions(vault))
    }

    /// Open and migrate the database named by `url` (see `Config::database_url`).
    pub(crate) async fn open(url: &str) -> anyhow::Result<Self> {
        if url.starts_with("postgres://") || url.starts_with("postgresql://") {
            #[cfg(feature = "postgres")]
            return Ok(Self::Postgres(postgres::Postgres::open(url).await?));
            #[cfg(not(feature = "postgres"))]
            bail!("Postgres support not built in (cargo feature `postgres`)");
        }
        let target = sqlite_target(url)?;
        Ok(Self::Sqlite(sqlite::Sqlite::open(target).await?))
    }

    pub(crate) async fn ping(&self) -> anyhow::Result<()> {
        dispatch!(self, s => s.ping())
    }

    pub(crate) async fn join(&self, vault: VaultId) -> anyhow::Result<Option<StoredJoin>> {
        dispatch!(self, s => s.join(vault))
    }

    pub(crate) async fn usage(&self, vault: VaultId) -> anyhow::Result<Option<StoredUsage>> {
        dispatch!(self, s => s.usage(vault))
    }

    pub(crate) async fn admin_overview(
        &self,
        after: Option<VaultId>,
        now_ms: u64,
    ) -> anyhow::Result<admin::StoredAdminOverview> {
        dispatch!(self, s => s.admin_overview(after, now_ms))
    }

    /// Advance the existing vault's last successful sync activity, never moving backwards.
    pub(crate) async fn record_sync(&self, vault: VaultId, at_ms: u64) -> anyhow::Result<()> {
        dispatch!(self, s => s.record_sync(vault, at_ms))
    }

    /// Create under the saved limits, falling back to configured `max_vaults` and `quota`.
    pub(crate) async fn create_vault(
        &self,
        vault: VaultId,
        join: Vec<u8>,
        anchor: Option<[u8; 32]>,
        max_vaults: u64,
        quota: u64,
    ) -> anyhow::Result<CreateVault> {
        dispatch!(self, s => s.create_vault(vault, join, anchor, max_vaults, quota))
    }

    /// Replace if still at the expected join and stored frames plus `join` fit the quota.
    /// `quota` is the configured fallback; `anchor` is stored only if absent.
    pub(crate) async fn replace_join(
        &self,
        vault: VaultId,
        join: Vec<u8>,
        anchor: Option<[u8; 32]>,
        expected: StoredJoin,
        quota: u64,
    ) -> anyhow::Result<ReplaceJoin> {
        dispatch!(self, s => s.replace_join(vault, join, anchor, expected, quota))
    }

    /// Remove the vault and everything stored for it (logs, devices, sessions, audit).
    /// Returns whether it existed.
    pub(crate) async fn delete_vault(&self, vault: VaultId) -> anyhow::Result<bool> {
        dispatch!(self, s => s.delete_vault(vault))
    }

    /// Store a challenge valid until `expires_ms`; drops expired ones.
    pub(crate) async fn add_challenge(
        &self,
        c: Challenge,
        expires_ms: u64,
        now_ms: u64,
    ) -> anyhow::Result<()> {
        dispatch!(self, s => s.add_challenge(c, expires_ms, now_ms))
    }

    /// Consume the challenge with this nonce hash; true if it was issued for `vault` and
    /// `device` and has not expired.
    pub(crate) async fn take_challenge(&self, c: Challenge, now_ms: u64) -> anyhow::Result<bool> {
        dispatch!(self, s => s.take_challenge(c, now_ms))
    }

    pub(crate) async fn device(
        &self,
        vault: VaultId,
        device: DeviceId,
    ) -> anyhow::Result<Option<DeviceRow>> {
        dispatch!(self, s => s.device(vault, device))
    }

    pub(crate) async fn register_device(
        &self,
        vault: VaultId,
        device: DeviceId,
        cert: Vec<u8>,
        max_devices: u32,
    ) -> anyhow::Result<RegisterDevice> {
        dispatch!(self, s => s.register_device(vault, device, cert, max_devices))
    }

    pub(crate) async fn add_session(&self, s: SessionRow) -> anyhow::Result<()> {
        dispatch!(self, st => st.add_session(s))
    }

    /// Vault and device of an unexpired session.
    pub(crate) async fn session(
        &self,
        token_hash: [u8; 32],
        now_ms: u64,
    ) -> anyhow::Result<Option<(VaultId, DeviceId)>> {
        dispatch!(self, s => s.session(token_hash, now_ms))
    }

    /// Devices with at least one stored frame.
    pub(crate) async fn heads(&self, vault: VaultId) -> anyhow::Result<Heads> {
        dispatch!(self, s => s.heads(vault))
    }

    pub(crate) async fn enrolled(
        &self,
        vault: VaultId,
    ) -> anyhow::Result<Vec<(DeviceId, Vec<u8>)>> {
        dispatch!(self, s => s.enrolled(vault))
    }

    pub(crate) async fn prune(&self, prune: Prune) -> anyhow::Result<bool> {
        dispatch!(self, s => s.prune(prune))
    }

    pub(crate) async fn retained_checkpoint(
        &self,
        vault: VaultId,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        dispatch!(self, s => s.retained_checkpoint(vault))
    }

    pub(crate) async fn seed_log(&self, seed: SeedLog) -> anyhow::Result<bool> {
        dispatch!(self, s => s.seed_log(seed))
    }

    pub(crate) async fn first_frame(
        &self,
        vault: VaultId,
        device: DeviceId,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        dispatch!(self, s => s.first_frame(vault, device))
    }

    /// `None` if the device is unknown.
    pub(crate) async fn read_chunk(
        &self,
        vault: VaultId,
        device: DeviceId,
        after: u64,
        max: usize,
    ) -> anyhow::Result<Option<Chunk>> {
        dispatch!(self, s => s.read_chunk(vault, device, after, max))
    }

    /// One transaction: compare head, check join version and quota (frames plus join file),
    /// store frames with the next vault sequence numbers, move the head.
    pub(crate) async fn append(&self, append: Append) -> anyhow::Result<Appended> {
        dispatch!(self, s => s.append(append))
    }

    /// Record a log read at `max(entry.at_ms, newest of the vault + 1)`; with `prune_before`,
    /// first drop entries of all vaults older than it.
    pub(crate) async fn add_audit(
        &self,
        vault: VaultId,
        entry: AuditEntry,
        prune_before: Option<u64>,
        keep: u64,
    ) -> anyhow::Result<()> {
        dispatch!(self, s => s.add_audit(vault, entry, prune_before, keep))
    }

    /// Entries of `vault` after `after_ms`, oldest first.
    pub(crate) async fn audit(
        &self,
        vault: VaultId,
        after_ms: u64,
        limit: u32,
    ) -> anyhow::Result<Vec<AuditEntry>> {
        dispatch!(self, s => s.audit(vault, after_ms, limit))
    }
}

/// Item ids as stored in `audit.items`: 16 bytes each, concatenated.
fn items_blob(items: &[ItemId]) -> Vec<u8> {
    items.iter().flat_map(|id| *id.as_bytes()).collect()
}

fn items_from_blob(blob: &[u8]) -> anyhow::Result<Vec<ItemId>> {
    let (chunks, rest) = blob.as_chunks::<16>();
    if !rest.is_empty() {
        bail!("unexpected audit items length in database");
    }
    Ok(chunks.iter().copied().map(ItemId::from_bytes).collect())
}

/// Login challenge row (nonce as SHA-256).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Challenge {
    pub(crate) nonce_hash: [u8; 32],
    pub(crate) vault: VaultId,
    pub(crate) device: DeviceId,
}

/// Session row (token as SHA-256).
#[derive(Debug, Clone, Copy)]
pub(crate) struct SessionRow {
    pub(crate) token_hash: [u8; 32],
    pub(crate) vault: VaultId,
    pub(crate) device: DeviceId,
    pub(crate) expires_ms: u64,
    pub(crate) now_ms: u64,
}

/// Where a SQLite database lives.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SqliteTarget {
    Memory,
    File(std::path::PathBuf),
}

fn sqlite_target(url: &str) -> anyhow::Result<SqliteTarget> {
    let rest = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))
        .unwrap_or(url);
    let path = rest.split_once('?').map_or(rest, |(path, _)| path);
    match path {
        "" => bail!("empty database path"),
        ":memory:" => Ok(SqliteTarget::Memory),
        _ if path.contains("://") => bail!("unsupported database URL scheme"),
        _ => Ok(SqliteTarget::File(path.into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_urls_and_plain_paths() -> anyhow::Result<()> {
        assert_eq!(sqlite_target("sqlite::memory:")?, SqliteTarget::Memory);
        assert_eq!(sqlite_target("sqlite://:memory:")?, SqliteTarget::Memory);
        let file = |p: &str| SqliteTarget::File(p.into());
        assert_eq!(sqlite_target("sqlite:///data/s.db")?, file("/data/s.db"));
        assert_eq!(sqlite_target("sqlite://s.db?mode=rwc")?, file("s.db"));
        assert_eq!(
            sqlite_target("/tmp/x/server.sqlite3")?,
            file("/tmp/x/server.sqlite3")
        );
        assert!(sqlite_target("mysql://host/db").is_err());
        Ok(())
    }

    #[test]
    fn chunk_takes_first_frame_even_if_large() {
        let mut fill = ChunkFill::new(4);
        assert!(fill.take(1, &[1; 6], Some(&[])));
        assert!(!fill.take(2, &[2], Some(&[])));
        assert_eq!(fill.frames.len(), 6);
    }

    #[test]
    fn chunk_lists_record_items_unless_a_frame_predates_them() {
        let id = ItemId::from_bytes([9; 16]);
        let mut fill = ChunkFill::new(64);
        assert!(fill.take(4, &[1], Some(&[])));
        assert!(fill.take(5, &[2], Some(id.as_bytes())));
        let chunk = fill.chunk(
            Head {
                seq: 5,
                hash: [0; 32],
            },
            Vec::new(),
            None,
        );
        assert_eq!((chunk.until, chunk.items), (5, Some(vec![id])));
        let mut fill = ChunkFill::new(64);
        assert!(fill.take(1, &[1], Some(id.as_bytes())));
        assert!(fill.take(2, &[2], None));
        assert_eq!(fill.items, None);
    }
}
