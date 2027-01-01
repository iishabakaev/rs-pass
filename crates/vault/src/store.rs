//! SQLite layer: schema, meta key/value rows, record rows.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use rs_pass_crypto::Signature;
use rs_pass_model::{DeviceId, Hlc, ItemId, Record, VaultId};
use rusqlite::types::{FromSql, ToSql};
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::record::SignedRecord;
use crate::{Error, Result};

mod profile;
pub(crate) mod v2;

/// Schema at `user_version` 1 (v0.1.0). `IF NOT EXISTS`: files from before migrations
/// (`user_version` 0) already hold some of these tables.
const SCHEMA_1: &str = "
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS devices (
    id            BLOB PRIMARY KEY,
    verifying_key BLOB NOT NULL,
    cert          BLOB NOT NULL  -- sync-proto DeviceCert CBOR
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS records (
    seq         INTEGER PRIMARY KEY,
    item_id     BLOB NOT NULL,
    hlc_wall    INTEGER NOT NULL,
    hlc_counter INTEGER NOT NULL,
    device_id   BLOB NOT NULL,
    deleted     INTEGER NOT NULL,
    item_key    BLOB NOT NULL,
    index_ct    BLOB NOT NULL,
    secret_ct   BLOB NOT NULL,
    signature   BLOB NOT NULL,
    UNIQUE (item_id, hlc_wall, hlc_counter, device_id)
);
CREATE INDEX IF NOT EXISTS records_by_hlc ON records (hlc_wall, hlc_counter);
CREATE TABLE IF NOT EXISTS revocations (
    device_id      BLOB PRIMARY KEY,
    accepted_until INTEGER NOT NULL,
    revocation     BLOB NOT NULL,  -- sync-proto DeviceRevocation CBOR, user-signed
    pushed         INTEGER NOT NULL DEFAULT 0  -- written to the own log
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS membership (
    hash   BLOB PRIMARY KEY,
    entry  BLOB NOT NULL,         -- sync-proto membership Entry CBOR, user-signed
    pushed INTEGER NOT NULL DEFAULT 0  -- written to the own log
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS local_blobs (
    id    BLOB PRIMARY KEY,       -- keyed hash of the name (`LocalKey::name_id`)
    value BLOB NOT NULL           -- sealed under the local key; never synced
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS log_frames (
    device_id BLOB NOT NULL,
    seq       INTEGER NOT NULL,
    frame     BLOB NOT NULL,      -- verified wire frame, served to P2P peers
    hash      BLOB NOT NULL,      -- body hash: the cursor after this frame
    PRIMARY KEY (device_id, seq)
) WITHOUT ROWID;
";

/// A routing hint only. The caller must independently verify a V2 vault's pin and header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    V1,
    V2,
}

impl Profile {
    /// Read the main file without configuring or migrating it. Opening rechecks
    /// the actual database, which can differ after journal recovery.
    ///
    /// # Errors
    /// Missing file, unknown or mixed profile, or storage failure.
    pub fn inspect(path: &Path) -> Result<Self> {
        Store::inspect_profile(path)
    }
}

/// Record columns in [`read_row_at`] order (a macro so `concat!` builds `const` SQL).
macro_rules! columns {
    () => {
        "item_id, hlc_wall, hlc_counter, device_id, deleted, item_key, index_ct, secret_ct, signature"
    };
}

// Both queue length and selection must skip the same signed local-only revisions.
macro_rules! publishable {
    () => {
        " FROM records WHERE device_id = ?1 AND seq > ?2
          AND NOT EXISTS (SELECT 1 FROM meta WHERE key = ?3 || hex(records.signature))"
    };
}

const LATEST: &str = concat!(
    "SELECT ",
    columns!(),
    " FROM records WHERE seq IN (
         SELECT (SELECT n.seq FROM records n WHERE n.item_id = d.item_id
                 ORDER BY n.hlc_wall DESC, n.hlc_counter DESC, n.device_id DESC LIMIT 1)
         FROM (SELECT DISTINCT item_id FROM records) d)"
);

/// Statements kept prepared per connection (`prepare_cached`): every statement of this
/// module, with room to spare so the hot ones never evict each other.
const STATEMENT_CACHE: usize = 64;

#[derive(Debug)]
pub(crate) struct Store {
    conn: Connection,
    path: std::path::PathBuf,
    /// Drop after the connection so SQLite closes its files before directory cleanup.
    cache_dir: Option<tempfile::TempDir>,
}

/// Rolling back an outermost savepoint still needs RELEASE, which can fail
/// again under the same reader lock. Only nest savepoints inside a transaction.
pub(crate) enum Write<'a> {
    Outer(rusqlite::Transaction<'a>),
    Inner(rusqlite::Savepoint<'a>),
}

impl std::ops::Deref for Write<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        match self {
            Self::Outer(tx) => tx,
            Self::Inner(tx) => tx,
        }
    }
}

impl Write<'_> {
    pub(crate) fn commit(self) -> rusqlite::Result<()> {
        match self {
            Self::Outer(tx) => tx.commit(),
            Self::Inner(tx) => tx.commit(),
        }
    }
}

/// Device public key and its certificate (`DeviceCert` CBOR) by the user signing key.
pub(crate) struct DeviceRow {
    pub(crate) id: DeviceId,
    pub(crate) verifying_key: [u8; 32],
    pub(crate) cert: Vec<u8>,
}

impl Store {
    /// Reserve the destination before SQLite opens it. Competing creates cannot initialize
    /// the same database, even when both callers passed their earlier existence checks.
    pub(crate) fn create(path: &Path) -> Result<Self> {
        Self::create_exclusive(path, Ok)
    }

    /// Each service session owns its directory, even when several use the same state root.
    pub(crate) fn create_service_cache(root: &Path) -> Result<Self> {
        let mut builder = tempfile::Builder::new();
        builder.prefix("rs-pass-cache-");
        #[cfg(unix)]
        builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
        let dir = builder.tempdir_in(root).map_err(|source| Error::Io {
            op: "create service cache",
            source,
        })?;
        let mut store = Self::create(&dir.path().join("cache.rspass"))?;
        store.cache_dir = Some(dir);
        Ok(store)
    }

    /// Reserve a new vault path before SQLite opens it. On failure, close the store before
    /// removing the file reserved by this call.
    pub(crate) fn create_exclusive<T>(
        path: &Path,
        write: impl FnOnce(Self) -> Result<T>,
    ) -> Result<T> {
        let destination = profile::destination(path)?;
        profile::vacant(&destination)?;
        // A V2 creator reserves this same name while delivering its kit, before
        // the destination file exists. Once create_new succeeds the file suffices.
        let creating = profile::Reservation::new(&destination)?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        // Keep FILE_SHARE_READ | FILE_SHARE_WRITE, denying rename during delivery.
        #[cfg(windows)]
        std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 0x03);
        let reservation = options
            .open(&destination)
            .map_err(|source| profile::reserve_error(path, source))?;
        drop(creating);
        let written = Self::initialize(path, &destination, &reservation).and_then(write);
        #[cfg(unix)]
        profile::ensure_reserved(&destination, &reservation)?;
        drop(reservation);
        if written.is_err() {
            let _ = std::fs::remove_file(destination);
        }
        written
    }

    fn initialize(path: &Path, destination: &Path, reservation: &std::fs::File) -> Result<Self> {
        let mut conn = profile::open_new(destination, reservation)?;
        Self::configure(&conn)?;
        profile::migrate_v1(&mut conn)?;
        Ok(Self {
            conn,
            path: path.to_path_buf(),
            cache_dir: None,
        })
    }

    pub(crate) fn open(path: &Path) -> Result<Self> {
        let store = Self::open_metadata(path)?;
        crate::travel::ensure_available(&store)?;
        Ok(store)
    }

    pub(crate) fn open_metadata(path: &Path) -> Result<Self> {
        let mut conn = profile::open_checked(path, Profile::V1)?;
        Self::configure(&conn)?;
        profile::migrate_v1(&mut conn)?;
        Ok(Self {
            conn,
            path: path.to_path_buf(),
            cache_dir: None,
        })
    }

    fn configure(conn: &Connection) -> Result<()> {
        // Another process (e.g. a CLI command waiting to clear the clipboard) may hold the lock.
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.set_prepared_statement_cache_capacity(STATEMENT_CACHE);
        // Rollback journal keeps the vault one file; secure_delete overwrites purged rows.
        conn.execute_batch("PRAGMA journal_mode = DELETE; PRAGMA secure_delete = ON;")
            .map_err(|_| Error::Format)
    }

    /// All or nothing, including inside [`Self::begin_batch`].
    pub(crate) fn transaction(&mut self) -> Result<Write<'_>> {
        if self.conn.is_autocommit() {
            Ok(Write::Outer(self.conn.transaction()?))
        } else {
            Ok(Write::Inner(self.conn.savepoint()?))
        }
    }

    /// Reserve the writer before reading mutable preconditions. Nested writes
    /// inside a Vault batch use savepoints instead.
    pub(crate) fn begin_batch(&self) -> Result<()> {
        Ok(self.conn.execute_batch("BEGIN IMMEDIATE")?)
    }

    /// A busy reader can block COMMIT even after all writes succeeded.
    /// Only a full ROLLBACK can reliably release the writer in that case.
    pub(crate) fn end_batch(&self, ok: bool) -> Result<()> {
        let result = if ok {
            self.conn.execute_batch("COMMIT")
        } else {
            Ok(())
        };
        if (!ok || result.is_err()) && !self.conn.is_autocommit() {
            self.conn.execute_batch("ROLLBACK")?;
        }
        Ok(result?)
    }

    pub(crate) fn meta<T: FromSql>(&self, key: &str) -> Result<Option<T>> {
        Ok(self
            .conn
            .prepare_cached("SELECT value FROM meta WHERE key = ?1")?
            .query_row([key], |r| r.get(0))
            .optional()?)
    }

    pub(crate) fn devices(&self) -> Result<Vec<DeviceRow>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT id, verifying_key, cert FROM devices")?;
        let rows = stmt.query_map([], |r| {
            Ok(DeviceRow {
                id: DeviceId::from_bytes(r.get(0)?),
                verifying_key: r.get(1)?,
                cert: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub(crate) fn insert(&self, signed: &SignedRecord) -> Result<()> {
        insert(&self.conn, signed)
    }

    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Own records stored after local row `after`, oldest first, with their row numbers.
    pub(crate) fn authored_after(
        &self,
        vault: VaultId,
        device: DeviceId,
        after: i64,
    ) -> Result<Vec<(i64, SignedRecord)>> {
        let mut stmt = self.conn.prepare_cached(concat!(
            "SELECT seq, ",
            columns!(),
            publishable!(),
            " ORDER BY seq"
        ))?;
        let rows = stmt.query_map(
            params![device.as_bytes(), after, crate::members::DRAFT_PREFIX],
            |r| {
                let seq: i64 = r.get(0)?;
                Ok((seq, read_row_at(vault, r, 1)))
            },
        )?;
        rows.map(|row| {
            let (seq, signed) = row?;
            Ok((seq, signed?))
        })
        .collect()
    }

    /// How many rows [`Self::authored_after`] returns, without reading them.
    pub(crate) fn count_authored_after(&self, device: DeviceId, after: i64) -> Result<usize> {
        let count: i64 = self
            .conn
            .prepare_cached(concat!("SELECT COUNT(*)", publishable!()))?
            .query_row(
                params![device.as_bytes(), after, crate::members::DRAFT_PREFIX],
                |r| r.get(0),
            )?;
        usize::try_from(count).map_err(|_| Error::Format)
    }

    /// Propagate a draft only to this automatic merge. An explicit edit has a new signature.
    pub(crate) fn inherit_draft(
        &self,
        local: &SignedRecord,
        device: DeviceId,
        hlc: Hlc,
    ) -> Result<()> {
        debug_assert!(!self.conn.is_autocommit());
        let (wall, counter) = hlc_columns(hlc)?;
        self.conn
            .prepare_cached(
                "INSERT OR IGNORE INTO meta(key,value)
             SELECT ?1 || hex(signature), 1 FROM records
             WHERE item_id = ?2 AND device_id = ?3 AND hlc_wall = ?4 AND hlc_counter = ?5
               AND EXISTS (SELECT 1 FROM meta WHERE key = ?1 || hex(?6))",
            )?
            .execute(params![
                crate::members::DRAFT_PREFIX,
                local.record.id.as_bytes(),
                device.as_bytes(),
                wall,
                counter,
                local.signature.to_bytes().as_slice(),
            ])?;
        Ok(())
    }

    /// Exact signed revision already stored. Conflicting content at the same author clock
    /// cannot be silently acknowledged as an idempotent delivery.
    pub(crate) fn contains_record(&self, signed: &SignedRecord) -> Result<bool> {
        let record = &signed.record;
        let (wall, counter) = hlc_columns(record.hlc)?;
        let signature: Option<Vec<u8>> = self.conn.prepare_cached(
            "SELECT signature FROM records WHERE item_id = ?1 AND hlc_wall = ?2 AND hlc_counter = ?3
             AND device_id = ?4",
        )?.query_row(params![record.id.as_bytes(), wall, counter, record.device.as_bytes()],
            |r| r.get(0)).optional()?;
        match signature {
            Some(bytes) if bytes != signed.signature.to_bytes() => Err(Error::Integrity(record.id)),
            other => Ok(other.is_some()),
        }
    }

    /// Highest record clock wall time (unix ms) by device, one scan for all devices.
    pub(crate) fn last_seen(&self) -> Result<HashMap<DeviceId, u64>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT device_id, MAX(hlc_wall) FROM records GROUP BY device_id")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)))?;
        let mut out = HashMap::new();
        for row in rows {
            let (device, wall) = row?;
            let device: [u8; 16] = device.try_into().map_err(|_| Error::Format)?;
            let wall = u64::try_from(wall).map_err(|_| Error::Format)?;
            out.insert(DeviceId::from_bytes(device), wall);
        }
        Ok(out)
    }

    /// Newest record of every item, tombstones included. Per item one step down the
    /// `UNIQUE` index from its end (no sort of all revisions).
    pub(crate) fn latest(&self, vault: VaultId) -> Result<Vec<SignedRecord>> {
        self.select(vault, LATEST, [])
    }

    /// All records of one item, newest first.
    pub(crate) fn item(&self, vault: VaultId, id: ItemId) -> Result<Vec<SignedRecord>> {
        self.select(
            vault,
            concat!(
                "SELECT ",
                columns!(),
                " FROM records WHERE item_id = ?1
                 ORDER BY hlc_wall DESC, hlc_counter DESC, device_id DESC"
            ),
            [id.as_bytes().as_slice()],
        )
    }

    /// Newest record of one item (the `UNIQUE` index in reverse).
    pub(crate) fn latest_of(&self, vault: VaultId, id: ItemId) -> Result<Option<SignedRecord>> {
        let mut stmt = self.conn.prepare_cached(concat!(
            "SELECT ",
            columns!(),
            " FROM records WHERE item_id = ?1
             ORDER BY hlc_wall DESC, hlc_counter DESC, device_id DESC LIMIT 1"
        ))?;
        stmt.query_row([id.as_bytes().as_slice()], |r| Ok(read_row(vault, r)))
            .optional()?
            .transpose()
    }

    /// Highest clock in the file; local clock resumes from it.
    pub(crate) fn max_hlc(&self) -> Result<Hlc> {
        let row: Option<(i64, i64)> = self
            .conn
            .prepare_cached(
                "SELECT hlc_wall, hlc_counter FROM records
                 ORDER BY hlc_wall DESC, hlc_counter DESC LIMIT 1",
            )?
            .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        row.map_or(Ok(Hlc::default()), |(w, c)| hlc_from(w, c))
    }

    fn select(
        &self,
        vault: VaultId,
        sql: &'static str,
        params: impl rusqlite::Params,
    ) -> Result<Vec<SignedRecord>> {
        let mut stmt = self.conn.prepare_cached(sql)?;
        let rows = stmt.query_map(params, |r| Ok(read_row(vault, r)))?;
        rows.map(|r| r?).collect()
    }
}

pub(crate) fn set_meta(conn: &Connection, key: &str, value: &dyn ToSql) -> Result<()> {
    conn.prepare_cached(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
    )?
    .execute(params![key, value])?;
    Ok(())
}

pub(crate) fn add_device(conn: &Connection, device: &DeviceRow) -> Result<()> {
    conn.prepare_cached("INSERT INTO devices (id, verifying_key, cert) VALUES (?1, ?2, ?3)")?
        .execute(params![
            device.id.as_bytes(),
            device.verifying_key,
            device.cert
        ])?;
    Ok(())
}

pub(crate) fn add_device_if_new(conn: &Connection, device: &DeviceRow) -> Result<bool> {
    let added = conn
        .prepare_cached(
            "INSERT OR IGNORE INTO devices (id, verifying_key, cert) VALUES (?1, ?2, ?3)",
        )?
        .execute(params![
            device.id.as_bytes(),
            device.verifying_key,
            device.cert
        ])?;
    Ok(added > 0)
}

/// Signed revocations (`DeviceRevocation` CBOR) with their `pushed` flag; verified by the caller.
pub(crate) fn revocations(conn: &Connection) -> Result<Vec<(Vec<u8>, bool)>> {
    let mut stmt = conn.prepare_cached("SELECT revocation, pushed FROM revocations")?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub(crate) fn mark_revocations_pushed(conn: &Connection, devices: &[DeviceId]) -> Result<()> {
    let mut stmt = conn.prepare_cached("UPDATE revocations SET pushed = 1 WHERE device_id = ?1")?;
    for d in devices {
        stmt.execute([d.as_bytes()])?;
    }
    Ok(())
}

/// Insert, or keep the one with the higher `accepted_until`. Returns whether it changed.
/// `pushed`: already in some device log (received), so not written to the own log again.
pub(crate) fn put_revocation(
    conn: &Connection,
    device: DeviceId,
    accepted_until: u64,
    cbor: &[u8],
    pushed: bool,
) -> Result<bool> {
    let until = i64::try_from(accepted_until).map_err(|_| Error::Format)?;
    let changed = conn
        .prepare_cached(
            "INSERT INTO revocations (device_id, accepted_until, revocation, pushed)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (device_id) DO UPDATE SET accepted_until = excluded.accepted_until,
                 revocation = excluded.revocation, pushed = excluded.pushed
             WHERE excluded.accepted_until > revocations.accepted_until",
        )?
        .execute(params![device.as_bytes(), until, cbor, pushed])?;
    Ok(changed > 0)
}

/// Recovered records may have been inserted after offline edits. Move those edits past the
/// published watermark so the next push sends each once. The caller holds a savepoint.
pub(crate) fn requeue_unpublished(
    conn: &Connection,
    device: DeviceId,
    published: &HashSet<[u8; 64]>,
    published_through: i64,
) -> Result<i64> {
    let mut pushed = published_through;
    let mut pending = Vec::new();
    {
        let mut stmt = conn
            .prepare_cached("SELECT seq, signature FROM records WHERE device_id=?1 ORDER BY seq")?;
        let mut rows = stmt.query([device.as_bytes()])?;
        while let Some(row) = rows.next()? {
            let seq: i64 = row.get(0)?;
            if seq <= published_through {
                continue;
            }
            let signature = blob_array::<64>(row, 1)?;
            if published.contains(&signature) {
                pushed = seq;
            } else {
                pending.push(seq);
            }
        }
    }
    let mut move_row = conn
        .prepare_cached("UPDATE records SET seq=(SELECT MAX(seq)+1 FROM records) WHERE seq=?1")?;
    for seq in pending.into_iter().take_while(|s| *s < pushed) {
        move_row.execute([seq])?;
    }
    Ok(pushed)
}

/// Replace all records of the item with a tombstone after the last locally published row.
pub(crate) fn purge(tx: &Connection, tombstone: &SignedRecord) -> Result<()> {
    insert_row(tx, tombstone)?;
    tx.prepare_cached("DELETE FROM records WHERE item_id = ?1 AND seq != ?2")?
        .execute(params![
            tombstone.record.id.as_bytes(),
            tx.last_insert_rowid()
        ])?;
    Ok(())
}

/// Insert without pruning, for a tombstone or a verbatim history transfer.
/// Ordinary revisions must use [`insert`].
pub(crate) fn insert_row(conn: &Connection, signed: &SignedRecord) -> Result<()> {
    let r = &signed.record;
    let (wall, counter) = hlc_columns(r.hlc)?;
    let id = r.id.as_bytes().as_slice();
    conn.prepare_cached(concat!(
        "INSERT INTO records (seq, ",
        columns!(),
        ") VALUES (MAX(COALESCE((SELECT MAX(seq) FROM records), 0),
                    COALESCE((SELECT value FROM meta WHERE key='sync.pushed_seq'), 0)) + 1,
                    ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"
    ))?
    .execute(params![
        id,
        wall,
        counter,
        r.device.as_bytes(),
        r.deleted,
        r.item_key,
        r.index,
        r.secret,
        signed.signature.to_bytes().as_slice(),
    ])?;
    Ok(())
}

/// Revisions kept per item, newest first (`docs/product/item-types.md` § History).
const KEEP_REVISIONS: i64 = 32;

pub(crate) fn insert(conn: &Connection, signed: &SignedRecord) -> Result<()> {
    insert_row(conn, signed)?;
    let id = signed.record.id.as_bytes().as_slice();
    // Counting on the `UNIQUE` index is cheaper than the trim; most items stay below.
    let kept: i64 = conn
        .prepare_cached("SELECT COUNT(*) FROM records WHERE item_id = ?1")?
        .query_row([id], |row| row.get(0))?;
    if kept > KEEP_REVISIONS {
        conn.prepare_cached(
            "DELETE FROM records WHERE item_id = ?1 AND seq NOT IN (
                 SELECT seq FROM records WHERE item_id = ?1
                 ORDER BY hlc_wall DESC, hlc_counter DESC, device_id DESC LIMIT ?2)",
        )?
        .execute(params![id, KEEP_REVISIONS])?;
    }
    Ok(())
}

/// Rows hold untrusted bytes: a row of the wrong shape counts as tampered,
/// content is checked by signature verification.
fn read_row(vault: VaultId, r: &Row<'_>) -> Result<SignedRecord> {
    read_row_at(vault, r, 0)
}

/// Row whose record columns start at `at` (columns before it hold other data).
fn read_row_at(vault: VaultId, r: &Row<'_>, at: usize) -> Result<SignedRecord> {
    let id = ItemId::from_bytes(r.get(at).map_err(|_| Error::Format)?);
    let shape = |e: rusqlite::Error| match e {
        rusqlite::Error::FromSqlConversionFailure(..)
        | rusqlite::Error::InvalidColumnType(..)
        | rusqlite::Error::IntegralValueOutOfRange(..) => Error::Integrity(id),
        other => Error::Storage(other),
    };
    let hlc = hlc_from(r.get(at + 1).map_err(shape)?, r.get(at + 2).map_err(shape)?)
        .map_err(|_| Error::Integrity(id))?;
    let record = Record {
        id,
        vault_id: vault,
        hlc,
        device: DeviceId::from_bytes(r.get(at + 3).map_err(shape)?),
        deleted: r.get(at + 4).map_err(shape)?,
        item_key: r.get(at + 5).map_err(shape)?,
        index: r.get(at + 6).map_err(shape)?,
        secret: r.get(at + 7).map_err(shape)?,
    };
    let signature = Signature::from_bytes(&blob_array(r, at + 8).map_err(shape)?);
    Ok(SignedRecord { record, signature })
}

fn blob_array<const N: usize>(r: &Row<'_>, idx: usize) -> rusqlite::Result<[u8; N]> {
    let bytes: Vec<u8> = r.get(idx)?;
    bytes.try_into().map_err(|b: Vec<u8>| {
        rusqlite::Error::FromSqlConversionFailure(
            idx,
            rusqlite::types::Type::Blob,
            format!("expected {N} bytes, got {}", b.len()).into(),
        )
    })
}

fn hlc_columns(hlc: Hlc) -> Result<(i64, i64)> {
    let wall = i64::try_from(hlc.wall_ms()).map_err(|_| Error::Format)?;
    Ok((wall, i64::from(hlc.counter())))
}

fn hlc_from(wall: i64, counter: i64) -> Result<Hlc> {
    let wall = u64::try_from(wall).map_err(|_| Error::Format)?;
    let counter = u32::try_from(counter).map_err(|_| Error::Format)?;
    Ok(Hlc::new(wall, counter))
}

/// Membership entries: `(cbor, pushed)`.
pub(crate) fn membership_entries(conn: &Connection) -> Result<Vec<(Vec<u8>, bool)>> {
    let mut stmt = conn.prepare_cached("SELECT entry, pushed FROM membership")?;
    let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Membership entries not yet written to the own log.
pub(crate) fn count_unpushed_entries(conn: &Connection) -> Result<usize> {
    let count: i64 = conn
        .prepare_cached("SELECT COUNT(*) FROM membership WHERE pushed = 0")?
        .query_row([], |r| r.get(0))?;
    usize::try_from(count).map_err(|_| Error::Format)
}

/// Returns whether the entry was new.
pub(crate) fn put_entry(
    conn: &Connection,
    hash: &[u8; 32],
    cbor: &[u8],
    pushed: bool,
) -> Result<bool> {
    let added = conn
        .prepare_cached(
            "INSERT OR IGNORE INTO membership (hash, entry, pushed) VALUES (?1, ?2, ?3)",
        )?
        .execute(params![hash, cbor, pushed])?;
    Ok(added > 0)
}

pub(crate) fn mark_entries_pushed(conn: &Connection, hashes: &[[u8; 32]]) -> Result<()> {
    let mut stmt = conn.prepare_cached("UPDATE membership SET pushed = 1 WHERE hash = ?1")?;
    for h in hashes {
        stmt.execute([h])?;
    }
    Ok(())
}

/// Verified wire frames of `device` starting at `first_seq` (P2P serving).
pub(crate) fn put_frames(
    conn: &Connection,
    device: DeviceId,
    first_seq: u64,
    frames: &[Vec<u8>],
) -> Result<()> {
    if !frames.is_empty()
        && first_seq != 1
        && crate::sync::checkpoint::log_base(conn, device)?
            .is_none_or(|base| base.seq.checked_add(1) != Some(first_seq))
        && !conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM log_frames WHERE device_id=?1 AND seq=?2)",
            params![
                device.as_bytes(),
                i64::try_from(first_seq.checked_sub(1).ok_or(Error::Format)?)
                    .map_err(|_| Error::Format)?
            ],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Err(rs_pass_sync_proto::Error::Rollback.into());
    }
    let mut stmt = conn.prepare_cached(
        "INSERT INTO log_frames (device_id, seq, frame, hash) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(device_id,seq) DO NOTHING",
    )?;
    for (i, frame) in frames.iter().enumerate() {
        let seq = first_seq
            .checked_add(u64::try_from(i).map_err(|_| Error::Format)?)
            .ok_or(Error::Format)?;
        let cursor = rs_pass_sync_proto::frame_cursor(frame, seq)?;
        let seq = i64::try_from(seq).map_err(|_| Error::Format)?;
        if stmt.execute(params![device.as_bytes(), seq, frame, cursor.hash])? == 0 {
            let matches: bool = conn
                .prepare_cached("SELECT hash=?3 FROM log_frames WHERE device_id=?1 AND seq=?2")?
                .query_row(params![device.as_bytes(), seq, cursor.hash], |r| r.get(0))?;
            if !matches {
                return Err(rs_pass_sync_proto::Error::Fork.into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
