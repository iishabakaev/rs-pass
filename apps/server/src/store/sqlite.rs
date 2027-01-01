//! SQLite backend: one writer connection plus a pool of read connections (files are in WAL
//! mode, where readers block neither each other nor the writer); calls on the blocking pool.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context as _, anyhow};
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::server::{AuditEntry, DeviceHead, Head, Heads};
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};
use rusqlite_migration::{M, Migrations};

use super::{
    Append, Appended, Challenge, Chunk, ChunkFill, CreateVault, DeviceRow, RegisterDevice,
    ReplaceJoin, SessionRow, SqliteTarget, StoredJoin, StoredUsage, items_blob, items_from_blob,
};

mod activity;
mod admin;
mod device_access;
mod device_limit;
mod readers;
mod registration;
mod retention;
mod seed;
mod sharing;
mod storage_default;
mod vault_limit;

const MIGRATIONS: &[M<'static>] = &[
    M::up(include_str!("../../migrations/sqlite/0001_init.sql")),
    M::up(include_str!("../../migrations/sqlite/0002_anchor.sql")),
    M::up(include_str!("../../migrations/sqlite/0003_audit.sql")),
    M::up(include_str!("../../migrations/sqlite/0004_frame_item.sql")),
    M::up(include_str!(
        "../../migrations/sqlite/0005_sync_activity.sql"
    )),
    M::up(include_str!("../../migrations/sqlite/0006_vault_quota.sql")),
    M::up(include_str!(
        "../../migrations/sqlite/0007_registration.sql"
    )),
    M::up(include_str!("../../migrations/sqlite/0008_vault_limit.sql")),
    M::up(include_str!(
        "../../migrations/sqlite/0009_device_limit.sql"
    )),
    M::up(include_str!(
        "../../migrations/sqlite/0010_storage_default.sql"
    )),
    M::up(include_str!(
        "../../migrations/sqlite/0011_device_block.sql"
    )),
    M::up(include_str!("../../migrations/sqlite/0012_log_bases.sql")),
    M::up(include_str!(
        "../../migrations/sqlite/0013_snapshot_shares.sql"
    )),
    M::up(include_str!(
        "../../migrations/sqlite/0014_human_activity.sql"
    )),
];

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub(crate) struct Sqlite {
    writer: Arc<Mutex<Connection>>,
    /// `None` in memory: other connections would open other, empty databases.
    readers: Option<readers::Pool>,
}

impl Sqlite {
    pub(super) async fn open(target: SqliteTarget) -> anyhow::Result<Self> {
        let path = match &target {
            SqliteTarget::File(path) => Some(path.clone()),
            SqliteTarget::Memory => None,
        };
        let conn = tokio::task::spawn_blocking(move || connect(&target)).await??;
        Ok(Self {
            writer: Arc::new(Mutex::new(conn)),
            readers: path.map(readers::pool).transpose()?,
        })
    }

    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> rusqlite::Result<T> + Send + 'static,
    ) -> anyhow::Result<T> {
        let conn = Arc::clone(&self.writer);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().map_err(|_| anyhow!("database lock poisoned"))?;
            f(&mut guard).context("SQLite")
        })
        .await?
    }

    /// As [`Self::run`] on a read connection; the writer serves reads of an in-memory database.
    async fn read<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Connection) -> rusqlite::Result<T> + Send + 'static,
    ) -> anyhow::Result<T> {
        let Some(pool) = &self.readers else {
            return self.run(f).await;
        };
        let conn = pool.get().await.context("SQLite read connection")?;
        conn.interact(f)
            .await
            .map_err(|e| anyhow!("SQLite read: {e}"))?
            .context("SQLite")
    }

    pub(super) async fn ping(&self) -> anyhow::Result<()> {
        self.read(|c| c.query_row("SELECT 1", [], |_| Ok(()))).await
    }

    pub(super) async fn usage(&self, vault: VaultId) -> anyhow::Result<Option<StoredUsage>> {
        self.read(move |c| {
            c.query_row(
                "SELECT bytes, length(join_cbor),
                 (SELECT COUNT(*) FROM devices WHERE vault_id = vaults.id), quota_bytes
                 FROM vaults WHERE id = ?1",
                [vault.as_bytes()],
                |r| {
                    Ok(StoredUsage {
                        bytes: r.get::<_, u64>(0)?.saturating_add(r.get(1)?),
                        devices: r.get(2)?,
                        quota_bytes: r.get(3)?,
                    })
                },
            )
            .optional()
        })
        .await
    }

    pub(super) async fn join(&self, vault: VaultId) -> anyhow::Result<Option<StoredJoin>> {
        self.read(move |c| {
            c.query_row(
                "SELECT join_cbor, join_version, anchor FROM vaults WHERE id = ?1",
                [vault.as_bytes()],
                |r| {
                    Ok(StoredJoin {
                        bytes: r.get(0)?,
                        version: r.get(1)?,
                        anchor: r.get(2)?,
                    })
                },
            )
            .optional()
        })
        .await
    }

    pub(super) async fn delete_vault(&self, vault: VaultId) -> anyhow::Result<bool> {
        self.run(move |c| {
            let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let v = vault.as_bytes();
            for table in ["frames", "devices", "sessions", "challenges", "audit"] {
                tx.execute(&format!("DELETE FROM {table} WHERE vault_id = ?1"), [v])?;
            }
            let existed = tx.execute("DELETE FROM vaults WHERE id = ?1", [v])? > 0;
            tx.commit()?;
            Ok(existed)
        })
        .await
    }

    pub(super) async fn create_vault(
        &self,
        vault: VaultId,
        join: Vec<u8>,
        anchor: Option<[u8; 32]>,
        max_vaults: u64,
        quota: u64,
    ) -> anyhow::Result<CreateVault> {
        self.run(move |c| {
            let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let exists: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM vaults WHERE id = ?1)",
                [vault.as_bytes()],
                |r| r.get(0),
            )?;
            if exists {
                return Ok(CreateVault::Exists);
            }
            let count: u64 = tx.query_row("SELECT COUNT(*) FROM vaults", [], |r| r.get(0))?;
            let max_vaults = tx
                .query_row(
                    "SELECT max_vaults FROM admin_vault_limit WHERE id = 1",
                    [],
                    |r| r.get::<_, u64>(0),
                )
                .optional()?
                .unwrap_or(max_vaults);
            if max_vaults > 0 && count >= max_vaults {
                return Ok(CreateVault::Limit);
            }
            if join.len() as u64 > storage_default::effective_quota(&tx, None, quota)? {
                return Ok(CreateVault::Limit);
            }
            tx.execute(
                "INSERT INTO vaults (id, join_cbor, join_version, vault_seq, bytes, anchor)
                 VALUES (?1, ?2, 1, 0, 0, ?3)",
                params![vault.as_bytes(), join, anchor],
            )?;
            tx.commit()?;
            Ok(CreateVault::Created)
        })
        .await
    }

    pub(super) async fn replace_join(
        &self,
        vault: VaultId,
        join: Vec<u8>,
        anchor: Option<[u8; 32]>,
        expected: StoredJoin,
        quota: u64,
    ) -> anyhow::Result<ReplaceJoin> {
        self.run(move |c| {
            let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let stored: Option<(u64, Option<u64>)> = tx
                .query_row(
                    "SELECT bytes, quota_bytes FROM vaults
                 WHERE id = ?1 AND join_version = ?2 AND join_cbor = ?3 AND anchor IS ?4",
                    params![
                        vault.as_bytes(),
                        expected.version,
                        expected.bytes,
                        expected.anchor
                    ],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((bytes, stored_quota)) = stored else {
                return Ok(ReplaceJoin::Conflict);
            };
            let quota = storage_default::effective_quota(&tx, stored_quota, quota)?;
            if bytes.saturating_add(join.len() as u64) > quota {
                return Ok(ReplaceJoin::Quota);
            }
            tx.execute(
                "UPDATE vaults SET join_cbor = ?2, join_version = join_version + 1,
                 anchor = COALESCE(anchor, ?3) WHERE id = ?1",
                params![vault.as_bytes(), join, anchor],
            )?;
            tx.commit()?;
            Ok(ReplaceJoin::Replaced)
        })
        .await
    }

    pub(super) async fn add_challenge(
        &self,
        ch: Challenge,
        expires_ms: u64,
        now_ms: u64,
    ) -> anyhow::Result<()> {
        self.run(move |c| {
            c.execute("DELETE FROM challenges WHERE expires_ms < ?1", [now_ms])?;
            c.execute(
                "INSERT INTO challenges (nonce_hash, vault_id, device_id, expires_ms)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    ch.nonce_hash,
                    ch.vault.as_bytes(),
                    ch.device.as_bytes(),
                    expires_ms
                ],
            )?;
            Ok(())
        })
        .await
    }

    pub(super) async fn take_challenge(&self, ch: Challenge, now_ms: u64) -> anyhow::Result<bool> {
        self.run(move |c| {
            let row: Option<([u8; 16], [u8; 16], u64)> = c
                .query_row(
                    "DELETE FROM challenges WHERE nonce_hash = ?1
                     RETURNING vault_id, device_id, expires_ms",
                    [ch.nonce_hash],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            Ok(row.is_some_and(|(v, d, expires)| {
                v == *ch.vault.as_bytes() && d == *ch.device.as_bytes() && expires >= now_ms
            }))
        })
        .await
    }

    pub(super) async fn device(
        &self,
        vault: VaultId,
        device: DeviceId,
    ) -> anyhow::Result<Option<DeviceRow>> {
        self.read(move |c| device_row(c, vault, device)).await
    }

    pub(super) async fn register_device(
        &self,
        vault: VaultId,
        device: DeviceId,
        cert: Vec<u8>,
        max_devices: u32,
    ) -> anyhow::Result<RegisterDevice> {
        self.run(move |c| {
            let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let result = register_device_in(&tx, vault, device, &cert, max_devices)?;
            tx.commit()?;
            Ok(result)
        })
        .await
    }

    pub(super) async fn add_session(&self, s: SessionRow) -> anyhow::Result<()> {
        self.run(move |c| {
            c.execute("DELETE FROM sessions WHERE expires_ms < ?1", [s.now_ms])?;
            c.execute(
                "INSERT INTO sessions (token_hash, vault_id, device_id, expires_ms)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    s.token_hash,
                    s.vault.as_bytes(),
                    s.device.as_bytes(),
                    s.expires_ms
                ],
            )?;
            Ok(())
        })
        .await
    }

    pub(super) async fn session(
        &self,
        token_hash: [u8; 32],
        now_ms: u64,
    ) -> anyhow::Result<Option<(VaultId, DeviceId)>> {
        self.read(move |c| {
            c.query_row(
                "SELECT vault_id, device_id FROM sessions
                 WHERE token_hash = ?1 AND expires_ms >= ?2",
                params![token_hash, now_ms],
                |r| {
                    Ok((
                        VaultId::from_bytes(r.get(0)?),
                        DeviceId::from_bytes(r.get(1)?),
                    ))
                },
            )
            .optional()
        })
        .await
    }

    pub(super) async fn heads(&self, vault: VaultId) -> anyhow::Result<Heads> {
        self.read(move |c| {
            let mut stmt = c.prepare_cached(super::HEADS_SQL)?;
            let mut rows = stmt.query([vault.as_bytes()])?;
            let mut devices = Vec::new();
            let mut vault_seq = 0;
            while let Some(row) = rows.next()? {
                vault_seq = row.get(0)?;
                if let Some(id) = row.get::<_, Option<[u8; 16]>>(1)? {
                    devices.push(DeviceHead {
                        device_id: DeviceId::from_bytes(id),
                        head: Head {
                            seq: row.get(2)?,
                            hash: row.get(3)?,
                        },
                    });
                }
            }
            Ok(Heads { devices, vault_seq })
        })
        .await
    }

    pub(super) async fn first_frame(
        &self,
        vault: VaultId,
        device: DeviceId,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        self.read(move |c| frame_at(c, vault, device, 1)).await
    }

    pub(super) async fn read_chunk(
        &self,
        vault: VaultId,
        device: DeviceId,
        after: u64,
        max: usize,
    ) -> anyhow::Result<Option<Chunk>> {
        self.read(move |c| {
            let tx = c.transaction()?;
            let Some(row) = device_row(&tx, vault, device)? else {
                return Ok(None);
            };
            let base = retention::base(&tx, vault, device)?;
            let first = if after > 0 || base.is_some() {
                frame_at(&tx, vault, device, 1)?.unwrap_or_default()
            } else {
                Vec::new()
            };
            let mut fill = ChunkFill::new(max);
            let mut stmt = tx.prepare(
                "SELECT seq, frame, item_id FROM frames
                 WHERE vault_id = ?1 AND device_id = ?2 AND seq > ?3 ORDER BY seq",
            )?;
            let after = base.map_or(after, |base| after.max(base.seq));
            let mut rows = stmt.query(params![vault.as_bytes(), device.as_bytes(), after])?;
            while let Some(r) = rows.next()? {
                let item = r.get_ref(2)?.as_blob_or_null()?;
                if !fill.take(r.get(0)?, r.get_ref(1)?.as_blob()?, item) {
                    break;
                }
            }
            Ok(Some(fill.chunk(row.head, first, base)))
        })
        .await
    }

    pub(super) async fn append(&self, a: Append) -> anyhow::Result<Appended> {
        self.run(move |c| {
            let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let outcome = append_in(&tx, &a)?;
            if outcome == Appended::Done {
                tx.commit()?;
            }
            Ok(outcome)
        })
        .await
    }

    pub(super) async fn add_audit(
        &self,
        vault: VaultId,
        e: AuditEntry,
        prune_before: Option<u64>,
        keep: u64,
    ) -> anyhow::Result<()> {
        self.run(move |c| {
            let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if let Some(before) = prune_before {
                tx.execute("DELETE FROM audit WHERE at_ms < ?1", [before])?;
            }
            let newest: Option<u64> = tx.query_row(
                "SELECT MAX(at_ms) FROM audit WHERE vault_id = ?1",
                [vault.as_bytes()],
                |r| r.get(0),
            )?;
            let at_ms = newest.map_or(e.at_ms, |n| e.at_ms.max(n + 1));
            tx.execute(
                "INSERT INTO audit (vault_id, at_ms, device_id, user_id, ip, log_device,
                 after_seq, until_seq, items) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    vault.as_bytes(),
                    at_ms,
                    e.device_id.as_bytes(),
                    e.user_id,
                    e.ip,
                    e.log_device.as_bytes(),
                    e.after,
                    e.until,
                    items_blob(&e.items)
                ],
            )?;
            if keep > 0 {
                // Newest `keep` rows of this vault stay (at_ms is unique per vault).
                tx.execute(
                    "DELETE FROM audit WHERE vault_id = ?1 AND at_ms <= (SELECT at_ms FROM audit
                     WHERE vault_id = ?1 ORDER BY at_ms DESC LIMIT 1 OFFSET ?2)",
                    params![vault.as_bytes(), keep],
                )?;
            }
            tx.commit()
        })
        .await
    }

    pub(super) async fn audit(
        &self,
        vault: VaultId,
        after_ms: u64,
        limit: u32,
    ) -> anyhow::Result<Vec<AuditEntry>> {
        let rows = self
            .read(move |c| {
                let mut stmt = c.prepare(
                    "SELECT at_ms, device_id, user_id, ip, log_device, after_seq, until_seq, items
                     FROM audit WHERE vault_id = ?1 AND at_ms > ?2 ORDER BY at_ms LIMIT ?3",
                )?;
                stmt.query_map(params![vault.as_bytes(), after_ms, limit], |r| {
                    let entry = AuditEntry {
                        at_ms: r.get(0)?,
                        device_id: DeviceId::from_bytes(r.get(1)?),
                        user_id: r.get(2)?,
                        ip: r.get(3)?,
                        log_device: DeviceId::from_bytes(r.get(4)?),
                        after: r.get(5)?,
                        until: r.get(6)?,
                        items: Vec::new(),
                    };
                    Ok((entry, r.get::<_, Vec<u8>>(7)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()
            })
            .await?;
        rows.into_iter()
            .map(|(mut entry, items)| {
                entry.items = items_from_blob(&items)?;
                Ok(entry)
            })
            .collect()
    }
}

fn connect(target: &SqliteTarget) -> anyhow::Result<Connection> {
    let mut conn = match target {
        SqliteTarget::Memory => Connection::open_in_memory()?,
        SqliteTarget::File(path) => {
            let conn = Connection::open(path)
                .with_context(|| format!("cannot open database {}", path.display()))?;
            conn.pragma_update(None, "journal_mode", "WAL")?;
            conn
        }
    };
    conn.pragma_update(None, "foreign_keys", true)?;
    conn.busy_timeout(BUSY_TIMEOUT)?;
    Migrations::from_slice(MIGRATIONS)
        .to_latest(&mut conn)
        .context("database migration")?;
    Ok(conn)
}

fn register_device_in(
    tx: &Connection,
    vault: VaultId,
    device: DeviceId,
    cert: &[u8],
    max_devices: u32,
) -> rusqlite::Result<RegisterDevice> {
    if let Some(row) = device_row(tx, vault, device)? {
        return Ok(RegisterDevice::Exists(row.cert));
    }
    let max_devices = tx
        .query_row(
            "SELECT max_devices_per_vault FROM admin_device_limit WHERE id = 1",
            [],
            |r| r.get::<_, u32>(0),
        )
        .optional()?
        .unwrap_or(max_devices);
    let count: u64 = tx.query_row(
        "SELECT COUNT(*) FROM devices WHERE vault_id = ?1",
        [vault.as_bytes()],
        |r| r.get(0),
    )?;
    if count >= u64::from(max_devices) {
        return Ok(RegisterDevice::Limit);
    }
    tx.execute(
        "INSERT INTO devices (vault_id, device_id, cert, head_seq, head_hash)
                 VALUES (?1, ?2, ?3, 0, ?4)",
        params![vault.as_bytes(), device.as_bytes(), cert, [0u8; 32]],
    )?;
    Ok(RegisterDevice::Registered)
}

fn device_row(
    c: &Connection,
    vault: VaultId,
    device: DeviceId,
) -> rusqlite::Result<Option<DeviceRow>> {
    c.query_row(
        "SELECT cert, head_seq, head_hash FROM devices WHERE vault_id = ?1 AND device_id = ?2",
        [vault.as_bytes(), device.as_bytes()],
        |r| {
            Ok(DeviceRow {
                cert: r.get(0)?,
                head: Head {
                    seq: r.get(1)?,
                    hash: r.get(2)?,
                },
            })
        },
    )
    .optional()
}

fn frame_at(
    c: &Connection,
    vault: VaultId,
    device: DeviceId,
    seq: u64,
) -> rusqlite::Result<Option<Vec<u8>>> {
    c.query_row(
        "SELECT frame FROM frames WHERE vault_id = ?1 AND device_id = ?2 AND seq = ?3",
        params![vault.as_bytes(), device.as_bytes(), seq],
        |r| r.get(0),
    )
    .optional()
}

fn append_in(tx: &Connection, a: &Append) -> rusqlite::Result<Appended> {
    let (join_version, vault_seq, bytes, join_len, quota): (u64, u64, u64, u64, Option<u64>) = tx
        .query_row(
        "SELECT join_version, vault_seq, bytes, length(join_cbor), quota_bytes
         FROM vaults WHERE id = ?1",
        [a.vault.as_bytes()],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
    )?;
    if join_version != a.join_version {
        return Ok(Appended::JoinChanged);
    }
    if let Some(mirror) = &a.mirror {
        let blocked: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM devices WHERE vault_id=?1 AND device_id IN (?2,?3) AND server_blocked=1)",
            params![a.vault.as_bytes(), a.device.as_bytes(), mirror.sender.as_bytes()], |row| row.get(0),
        )?;
        if blocked {
            return Ok(Appended::Forbidden);
        }
        let registered = register_device_in(
            tx,
            a.vault,
            a.device,
            &mirror.certificate,
            mirror.device_limit,
        )?;
        if let Some(failure) = mirror.registration_failure(registered) {
            return Ok(failure);
        }
    }
    let head = device_row(tx, a.vault, a.device)?
        .map(|row| row.head)
        .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
    if head != a.expected {
        return Ok(Appended::Diverged(head));
    }
    let added: u64 = a.frames.iter().map(|f| f.bytes.len() as u64).sum();
    let quota = storage_default::effective_quota(tx, quota, a.quota)?;
    if bytes.saturating_add(join_len).saturating_add(added) > quota {
        return Ok(Appended::Quota);
    }
    let mut insert = tx.prepare(
        "INSERT INTO frames (vault_id, device_id, seq, vault_seq, frame, item_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    for (i, frame) in (1u64..).zip(&a.frames) {
        let row = params![
            a.vault.as_bytes(),
            a.device.as_bytes(),
            a.expected.seq + i,
            vault_seq + i,
            frame.bytes,
            frame.item_column()
        ];
        insert.execute(row)?;
    }
    let count = a.frames.len() as u64;
    tx.execute(
        "UPDATE vaults SET vault_seq = ?2, bytes = ?3 WHERE id = ?1",
        params![a.vault.as_bytes(), vault_seq + count, bytes + added],
    )?;
    tx.execute(
        "UPDATE devices SET head_seq = ?3, head_hash = ?4 WHERE vault_id = ?1 AND device_id = ?2",
        params![
            a.vault.as_bytes(),
            a.device.as_bytes(),
            a.head.seq,
            a.head.hash
        ],
    )?;
    Ok(Appended::Done)
}

#[cfg(test)]
mod tests;
