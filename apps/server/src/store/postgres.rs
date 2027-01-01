//! Postgres backend (feature `postgres`). The pool and diagnostic probe share one TLS policy.

use anyhow::Context as _;
use deadpool_postgres::{Manager, Pool};
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::server::{AuditEntry, Head};
use tokio_postgres::Row;
use tokio_postgres::types::ToSql;

use super::{
    Challenge, CreateVault, DeviceRow, RegisterDevice, ReplaceJoin, SessionRow, StoredJoin,
    StoredUsage, items_blob, items_from_blob,
};

mod activity;
mod admin;
mod device_access;
mod device_limit;
mod log;
mod registration;
mod sharing;
mod storage_default;
mod transport;
mod vault_limit;

/// Versioned schema files, applied in order inside one transaction.
const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../../migrations/postgres/0001_init.sql")),
    (2, include_str!("../../migrations/postgres/0002_anchor.sql")),
    (3, include_str!("../../migrations/postgres/0003_audit.sql")),
    (
        4,
        include_str!("../../migrations/postgres/0004_frame_item.sql"),
    ),
    (
        5,
        include_str!("../../migrations/postgres/0005_sync_activity.sql"),
    ),
    (
        6,
        include_str!("../../migrations/postgres/0006_vault_quota.sql"),
    ),
    (
        7,
        include_str!("../../migrations/postgres/0007_registration.sql"),
    ),
    (
        8,
        include_str!("../../migrations/postgres/0008_vault_limit.sql"),
    ),
    (
        9,
        include_str!("../../migrations/postgres/0009_device_limit.sql"),
    ),
    (
        10,
        include_str!("../../migrations/postgres/0010_storage_default.sql"),
    ),
    (
        11,
        include_str!("../../migrations/postgres/0011_device_block.sql"),
    ),
    (
        12,
        include_str!("../../migrations/postgres/0012_log_bases.sql"),
    ),
    (
        13,
        include_str!("../../migrations/postgres/0013_snapshot_shares.sql"),
    ),
    (
        14,
        include_str!("../../migrations/postgres/0014_human_activity.sql"),
    ),
];
/// Serializes vault creation so `max_vaults` holds under concurrency.
const CREATE_VAULT_LOCK: i64 = 0x7273_7061_7373;
/// Serializes schema migration across servers sharing the database.
const MIGRATE_LOCK: i64 = 0x7273_7061_7374;
/// Frames fetched per round trip while filling a chunk.
const PAGE: i64 = 64;

#[derive(Debug, Clone)]
pub(crate) struct Postgres {
    pool: Pool,
}

fn int(v: u64) -> anyhow::Result<i64> {
    i64::try_from(v).context("integer out of range")
}

fn uint(row: &Row, i: usize) -> anyhow::Result<u64> {
    u64::try_from(row.try_get::<_, i64>(i)?).context("negative integer in database")
}

fn bytes<const N: usize>(row: &Row, i: usize) -> anyhow::Result<[u8; N]> {
    let v: Vec<u8> = row.try_get(i)?;
    v.try_into()
        .map_err(|_| anyhow::anyhow!("unexpected blob length in database"))
}

fn head(row: &Row, seq: usize) -> anyhow::Result<Head> {
    Ok(Head {
        seq: uint(row, seq)?,
        hash: bytes(row, seq + 1)?,
    })
}

impl Postgres {
    /// Probe an existing schema in a read-only transaction, without creating a pool or tables.
    pub(super) async fn migration_version(url: &str) -> anyhow::Result<u64> {
        let (config, tls) = transport::connection(url)?;
        let (mut client, connection) = config.connect(tls).await?;
        let query = async {
            let transaction = client.build_transaction().read_only(true).start().await?;
            let version: Option<i64> = transaction
                .query_one("SELECT MAX(version) FROM schema_migrations", &[])
                .await?
                .try_get(0)?;
            Ok(u64::try_from(version.unwrap_or(0))?)
        };
        tokio::pin!(query, connection);
        // Drive the connection in this future so a timeout drops it without a detached task.
        tokio::select! {
            result = &mut query => result,
            _ = &mut connection => anyhow::bail!("Postgres probe disconnected"),
        }
    }

    pub(super) async fn open(url: &str) -> anyhow::Result<Self> {
        let (config, tls) = transport::connection(url)?;
        let manager = Manager::new(config, tls);
        let pool = Pool::builder(manager).max_size(16).build()?;
        let store = Self { pool };
        store.migrate().await?;
        Ok(store)
    }

    async fn migrate(&self) -> anyhow::Result<()> {
        let mut client = self.pool.get().await.context("Postgres connection")?;
        let tx = client.transaction().await?;
        // Several servers may start at once; CREATE TABLE IF NOT EXISTS alone races.
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATE_LOCK])
            .await?;
        tx.batch_execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version BIGINT PRIMARY KEY)",
        )
        .await?;
        let current: Option<i64> = tx
            .query_one("SELECT MAX(version) FROM schema_migrations", &[])
            .await?
            .try_get(0)?;
        for (version, sql) in MIGRATIONS {
            if current.is_some_and(|c| c >= *version) {
                continue;
            }
            tx.batch_execute(sql)
                .await
                .with_context(|| format!("migration {version}"))?;
            tx.execute("INSERT INTO schema_migrations VALUES ($1)", &[version])
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub(super) async fn client(&self) -> anyhow::Result<deadpool_postgres::Client> {
        self.pool.get().await.context("Postgres connection")
    }

    async fn opt(&self, sql: &str, params: &[&(dyn ToSql + Sync)]) -> anyhow::Result<Option<Row>> {
        Ok(self.client().await?.query_opt(sql, params).await?)
    }

    async fn exec(&self, sql: &str, params: &[&(dyn ToSql + Sync)]) -> anyhow::Result<u64> {
        Ok(self.client().await?.execute(sql, params).await?)
    }

    pub(super) async fn ping(&self) -> anyhow::Result<()> {
        self.client().await?.simple_query("SELECT 1").await?;
        Ok(())
    }

    pub(super) async fn usage(&self, vault: VaultId) -> anyhow::Result<Option<StoredUsage>> {
        let sql = "SELECT bytes, octet_length(join_cbor)::bigint,
                   (SELECT COUNT(*) FROM devices WHERE vault_id = vaults.id), quota_bytes
                   FROM vaults WHERE id = $1";
        self.opt(sql, &[&&vault.as_bytes()[..]])
            .await?
            .map(|row| {
                Ok(StoredUsage {
                    bytes: uint(&row, 0)?.saturating_add(uint(&row, 1)?),
                    devices: uint(&row, 2)?,
                    quota_bytes: row
                        .try_get::<_, Option<i64>>(3)?
                        .map(u64::try_from)
                        .transpose()?,
                })
            })
            .transpose()
    }

    pub(super) async fn join(&self, vault: VaultId) -> anyhow::Result<Option<StoredJoin>> {
        let sql = "SELECT join_cbor, join_version, anchor FROM vaults WHERE id = $1";
        let Some(row) = self.opt(sql, &[&&vault.as_bytes()[..]]).await? else {
            return Ok(None);
        };
        let anchor: Option<Vec<u8>> = row.try_get(2)?;
        Ok(Some(StoredJoin {
            bytes: row.try_get(0)?,
            version: uint(&row, 1)?,
            anchor: anchor
                .map(<[u8; 32]>::try_from)
                .transpose()
                .map_err(|_| anyhow::anyhow!("unexpected anchor length in database"))?,
        }))
    }

    pub(super) async fn create_vault(
        &self,
        vault: VaultId,
        join: Vec<u8>,
        anchor: Option<[u8; 32]>,
        max_vaults: u64,
        quota: u64,
    ) -> anyhow::Result<CreateVault> {
        let id = &vault.as_bytes()[..];
        let anchor = anchor.map(Vec::from);
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&CREATE_VAULT_LOCK])
            .await?;
        if tx
            .query_opt("SELECT 1 FROM vaults WHERE id = $1", &[&id])
            .await?
            .is_some()
        {
            return Ok(CreateVault::Exists);
        }
        let count = uint(&tx.query_one("SELECT COUNT(*) FROM vaults", &[]).await?, 0)?;
        let max_vaults = tx
            .query_opt("SELECT max_vaults FROM admin_vault_limit WHERE id = 1", &[])
            .await?
            .as_ref()
            .map(|row| uint(row, 0))
            .transpose()?
            .unwrap_or(max_vaults);
        if max_vaults > 0 && count >= max_vaults {
            return Ok(CreateVault::Limit);
        }
        if join.len() as u64 > storage_default::effective_quota(&*tx, None, quota).await? {
            return Ok(CreateVault::Limit);
        }
        tx.execute(
            "INSERT INTO vaults (id, join_cbor, join_version, vault_seq, bytes, anchor)
             VALUES ($1, $2, 1, 0, 0, $3)",
            &[&id, &join, &anchor],
        )
        .await?;
        tx.commit().await?;
        Ok(CreateVault::Created)
    }

    pub(super) async fn replace_join(
        &self,
        vault: VaultId,
        join: Vec<u8>,
        anchor: Option<[u8; 32]>,
        expected: StoredJoin,
        quota: u64,
    ) -> anyhow::Result<ReplaceJoin> {
        let id = &vault.as_bytes()[..];
        let anchor = anchor.map(Vec::from);
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        let version = i64::try_from(expected.version)?;
        let expected_anchor = expected.anchor.map(Vec::from);
        let row = tx
            .query_opt(
                "SELECT bytes, quota_bytes FROM vaults
                 WHERE id = $1 AND join_version = $2 AND join_cbor = $3
                 AND anchor IS NOT DISTINCT FROM $4::bytea FOR UPDATE",
                &[&id, &version, &expected.bytes, &expected_anchor],
            )
            .await?;
        let Some(row) = row else {
            return Ok(ReplaceJoin::Conflict);
        };
        let stored_quota = row
            .try_get::<_, Option<i64>>(1)?
            .map(u64::try_from)
            .transpose()?;
        let quota = storage_default::effective_quota(&*tx, stored_quota, quota).await?;
        if uint(&row, 0)?.saturating_add(join.len() as u64) > quota {
            return Ok(ReplaceJoin::Quota);
        }
        tx.execute(
            "UPDATE vaults SET join_cbor = $2, join_version = join_version + 1,
             anchor = COALESCE(anchor, $3) WHERE id = $1",
            &[&id, &join, &anchor],
        )
        .await?;
        tx.commit().await?;
        Ok(ReplaceJoin::Replaced)
    }

    pub(super) async fn add_challenge(
        &self,
        ch: Challenge,
        expires_ms: u64,
        now_ms: u64,
    ) -> anyhow::Result<()> {
        self.exec(
            "DELETE FROM challenges WHERE expires_ms < $1",
            &[&int(now_ms)?],
        )
        .await?;
        let sql = "INSERT INTO challenges (nonce_hash, vault_id, device_id, expires_ms)
                   VALUES ($1, $2, $3, $4)";
        let params: [&(dyn ToSql + Sync); 4] = [
            &&ch.nonce_hash[..],
            &&ch.vault.as_bytes()[..],
            &&ch.device.as_bytes()[..],
            &int(expires_ms)?,
        ];
        self.exec(sql, &params).await?;
        Ok(())
    }

    pub(super) async fn take_challenge(&self, ch: Challenge, now_ms: u64) -> anyhow::Result<bool> {
        let sql = "DELETE FROM challenges WHERE nonce_hash = $1
                   RETURNING vault_id, device_id, expires_ms";
        let Some(row) = self.opt(sql, &[&&ch.nonce_hash[..]]).await? else {
            return Ok(false);
        };
        Ok(bytes::<16>(&row, 0)? == *ch.vault.as_bytes()
            && bytes::<16>(&row, 1)? == *ch.device.as_bytes()
            && uint(&row, 2)? >= now_ms)
    }

    pub(super) async fn device(
        &self,
        vault: VaultId,
        device: DeviceId,
    ) -> anyhow::Result<Option<DeviceRow>> {
        device_row(&**self.client().await?, vault, device).await
    }

    pub(super) async fn register_device(
        &self,
        vault: VaultId,
        device: DeviceId,
        cert: Vec<u8>,
        max_devices: u32,
    ) -> anyhow::Result<RegisterDevice> {
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        tx.execute(
            "SELECT 1 FROM vaults WHERE id = $1 FOR UPDATE",
            &[&vault.as_bytes().as_slice()],
        )
        .await?;
        let result = register_device_in(&tx, vault, device, &cert, max_devices).await?;
        tx.commit().await?;
        Ok(result)
    }

    pub(super) async fn add_session(&self, s: SessionRow) -> anyhow::Result<()> {
        self.exec(
            "DELETE FROM sessions WHERE expires_ms < $1",
            &[&int(s.now_ms)?],
        )
        .await?;
        let sql = "INSERT INTO sessions (token_hash, vault_id, device_id, expires_ms)
                   VALUES ($1, $2, $3, $4)";
        let params: [&(dyn ToSql + Sync); 4] = [
            &&s.token_hash[..],
            &&s.vault.as_bytes()[..],
            &&s.device.as_bytes()[..],
            &int(s.expires_ms)?,
        ];
        self.exec(sql, &params).await?;
        Ok(())
    }

    pub(super) async fn session(
        &self,
        token_hash: [u8; 32],
        now_ms: u64,
    ) -> anyhow::Result<Option<(VaultId, DeviceId)>> {
        let sql = "SELECT vault_id, device_id FROM sessions
                   WHERE token_hash = $1 AND expires_ms >= $2";
        let Some(row) = self.opt(sql, &[&&token_hash[..], &int(now_ms)?]).await? else {
            return Ok(None);
        };
        Ok(Some((
            VaultId::from_bytes(bytes(&row, 0)?),
            DeviceId::from_bytes(bytes(&row, 1)?),
        )))
    }

    pub(super) async fn delete_vault(&self, vault: VaultId) -> anyhow::Result<bool> {
        let v = &vault.as_bytes()[..];
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        for table in ["frames", "devices", "sessions", "challenges", "audit"] {
            tx.execute(&format!("DELETE FROM {table} WHERE vault_id = $1"), &[&v])
                .await?;
        }
        let existed = tx
            .execute("DELETE FROM vaults WHERE id = $1", &[&v])
            .await?
            > 0;
        tx.commit().await?;
        Ok(existed)
    }

    pub(super) async fn add_audit(
        &self,
        vault: VaultId,
        e: AuditEntry,
        prune_before: Option<u64>,
        keep: u64,
    ) -> anyhow::Result<()> {
        let v = &vault.as_bytes()[..];
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        if let Some(before) = prune_before {
            tx.execute("DELETE FROM audit WHERE at_ms < $1", &[&int(before)?])
                .await?;
        }
        // Serializes this vault's inserts: at_ms stays unique and increasing.
        tx.execute("SELECT 1 FROM vaults WHERE id = $1 FOR UPDATE", &[&v])
            .await?;
        let newest: Option<i64> = tx
            .query_one("SELECT MAX(at_ms) FROM audit WHERE vault_id = $1", &[&v])
            .await?
            .try_get(0)?;
        let at_ms = int(e.at_ms)?;
        let at_ms = newest.map_or(at_ms, |n| at_ms.max(n + 1));
        let user_id = e.user_id.map(Vec::from);
        let params: [&(dyn ToSql + Sync); 9] = [
            &v,
            &at_ms,
            &&e.device_id.as_bytes()[..],
            &user_id,
            &e.ip,
            &&e.log_device.as_bytes()[..],
            &int(e.after)?,
            &int(e.until)?,
            &items_blob(&e.items),
        ];
        tx.execute(
            "INSERT INTO audit (vault_id, at_ms, device_id, user_id, ip, log_device,
             after_seq, until_seq, items) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            &params,
        )
        .await?;
        if keep > 0 {
            // Newest `keep` rows of this vault stay (at_ms is unique per vault).
            tx.execute(
                "DELETE FROM audit WHERE vault_id = $1 AND at_ms <= (SELECT at_ms FROM audit
                 WHERE vault_id = $1 ORDER BY at_ms DESC LIMIT 1 OFFSET $2)",
                &[&v, &int(keep)?],
            )
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub(super) async fn audit(
        &self,
        vault: VaultId,
        after_ms: u64,
        limit: u32,
    ) -> anyhow::Result<Vec<AuditEntry>> {
        let rows = self
            .client()
            .await?
            .query(
                "SELECT at_ms, device_id, user_id, ip, log_device, after_seq, until_seq, items
                 FROM audit WHERE vault_id = $1 AND at_ms > $2 ORDER BY at_ms LIMIT $3",
                &[&&vault.as_bytes()[..], &int(after_ms)?, &i64::from(limit)],
            )
            .await?;
        rows.iter()
            .map(|row| {
                let user_id: Option<Vec<u8>> = row.try_get(2)?;
                Ok(AuditEntry {
                    at_ms: uint(row, 0)?,
                    device_id: DeviceId::from_bytes(bytes(row, 1)?),
                    user_id: user_id
                        .map(<[u8; 16]>::try_from)
                        .transpose()
                        .map_err(|_| anyhow::anyhow!("unexpected user id length in database"))?,
                    ip: row.try_get(3)?,
                    log_device: DeviceId::from_bytes(bytes(row, 4)?),
                    after: uint(row, 5)?,
                    until: uint(row, 6)?,
                    items: items_from_blob(row.try_get(7)?)?,
                })
            })
            .collect()
    }
}

/// Caller holds the vault row lock for admission and device count.
async fn register_device_in(
    tx: &tokio_postgres::Transaction<'_>,
    vault: VaultId,
    device: DeviceId,
    cert: &[u8],
    max_devices: u32,
) -> anyhow::Result<RegisterDevice> {
    let (v, d) = (vault.as_bytes().as_slice(), device.as_bytes().as_slice());
    if let Some(row) = device_row(tx, vault, device).await? {
        return Ok(RegisterDevice::Exists(row.cert));
    }
    let max_devices = tx
        .query_opt(
            "SELECT max_devices_per_vault FROM admin_device_limit WHERE id = 1",
            &[],
        )
        .await?
        .as_ref()
        .map(|row| uint(row, 0))
        .transpose()?
        .unwrap_or(u64::from(max_devices));
    let sql = "SELECT COUNT(*) FROM devices WHERE vault_id = $1";
    if uint(&tx.query_one(sql, &[&v]).await?, 0)? >= max_devices {
        return Ok(RegisterDevice::Limit);
    }
    tx.execute(
        "INSERT INTO devices (vault_id, device_id, cert, head_seq, head_hash)
             VALUES ($1, $2, $3, 0, $4)",
        &[&v, &d, &cert, &&[0u8; 32][..]],
    )
    .await?;
    Ok(RegisterDevice::Registered)
}

async fn device_row(
    c: &impl tokio_postgres::GenericClient,
    vault: VaultId,
    device: DeviceId,
) -> anyhow::Result<Option<DeviceRow>> {
    let row = c
        .query_opt(
            "SELECT cert, head_seq, head_hash FROM devices WHERE vault_id = $1 AND device_id = $2",
            &[&&vault.as_bytes()[..], &&device.as_bytes()[..]],
        )
        .await?;
    row.map(|row| {
        Ok(DeviceRow {
            cert: row.try_get(0)?,
            head: head(&row, 1)?,
        })
    })
    .transpose()
}
