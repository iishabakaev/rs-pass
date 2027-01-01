//! Administration metadata and persistent sync activity.

use rs_pass_model::VaultId;
use rusqlite::{TransactionBehavior, params};
use std::sync::Arc;
use std::time::Duration;

use super::Sqlite;
use crate::store::admin::{AdminTotals, AdminVault, StoredAdminOverview};

impl Sqlite {
    pub(in crate::store) async fn set_quota(
        &self,
        vault: VaultId,
        bytes: Option<u64>,
    ) -> anyhow::Result<bool> {
        self.run(move |c| {
            Ok(c.execute(
                "UPDATE vaults SET quota_bytes = ?2 WHERE id = ?1",
                params![vault.as_bytes(), bytes],
            )? > 0)
        })
        .await
    }

    pub(in crate::store) async fn revoke_sessions(&self, vault: VaultId) -> anyhow::Result<bool> {
        self.run(move |c| {
            let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let exists: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM vaults WHERE id = ?1)",
                [vault.as_bytes()],
                |row| row.get(0),
            )?;
            if exists {
                tx.execute(
                    "DELETE FROM sessions WHERE vault_id = ?1",
                    [vault.as_bytes()],
                )?;
            }
            tx.commit()?;
            Ok(exists)
        })
        .await
    }

    pub(in crate::store) async fn record_sync(
        &self,
        vault: VaultId,
        at_ms: u64,
    ) -> anyhow::Result<()> {
        let writer = Arc::clone(&self.writer);
        tokio::task::spawn_blocking(move || {
            let c = writer
                .try_lock()
                .map_err(|_| anyhow::anyhow!("sync activity writer unavailable"))?;
            // Reads must not queue behind a sync writer, including another server process.
            c.busy_timeout(Duration::ZERO)?;
            let recorded = c.execute(
                "UPDATE vaults SET last_sync_ms = ?2
                 WHERE id = ?1 AND (last_sync_ms IS NULL OR last_sync_ms < ?2)",
                params![vault.as_bytes(), at_ms],
            );
            c.busy_timeout(super::BUSY_TIMEOUT)?;
            recorded?;
            Ok(())
        })
        .await?
    }

    pub(in crate::store) async fn admin_overview(
        &self,
        after: Option<VaultId>,
        now_ms: u64,
    ) -> anyhow::Result<StoredAdminOverview> {
        self.read(move |c| {
            let tx = c.transaction()?;
            let totals = tx.query_row(
                "SELECT COUNT(*), COALESCE(SUM(bytes), 0),
                 COALESCE(SUM(length(join_cbor)), 0),
                 (SELECT COUNT(*) FROM devices),
                 (SELECT COUNT(*) FROM sessions
                  JOIN vaults ON vaults.id = sessions.vault_id WHERE expires_ms >= ?1)
                 FROM vaults",
                [now_ms],
                |row| {
                    Ok(AdminTotals {
                        vaults: row.get(0)?,
                        stored_bytes: row.get::<_, u64>(1)?.saturating_add(row.get(2)?),
                        devices: row.get(3)?,
                        active_sessions: row.get(4)?,
                    })
                },
            )?;
            let vaults = {
                let mut query = tx.prepare(
                    "WITH page AS (
                         SELECT id, bytes, length(join_cbor) AS join_bytes, last_sync_ms, quota_bytes FROM vaults
                         WHERE id > COALESCE(?1, x'') ORDER BY id LIMIT 101
                     ), device_counts AS (
                         SELECT vault_id, COUNT(*) AS n FROM devices
                         WHERE vault_id IN (SELECT id FROM page) GROUP BY vault_id
                     ), session_counts AS (
                         SELECT vault_id, COUNT(*) AS n FROM sessions
                         WHERE expires_ms >= ?2 AND vault_id IN (SELECT id FROM page)
                         GROUP BY vault_id
                     )
                     SELECT page.id, page.bytes, page.join_bytes,
                     COALESCE(device_counts.n, 0), COALESCE(session_counts.n, 0), page.last_sync_ms, page.quota_bytes
                     FROM page LEFT JOIN device_counts ON device_counts.vault_id = page.id
                     LEFT JOIN session_counts ON session_counts.vault_id = page.id
                     ORDER BY page.id",
                )?;
                let after = after.map(|id| *id.as_bytes());
                query
                    .query_map(params![after, now_ms], |row| {
                        Ok(AdminVault {
                            id: VaultId::from_bytes(row.get(0)?),
                            stored_bytes: row.get::<_, u64>(1)?.saturating_add(row.get(2)?),
                            devices: row.get(3)?,
                            active_sessions: row.get(4)?,
                            last_sync_ms: row.get(5)?,
                            quota_bytes: row.get(6)?,
                        })
                    })?
                    .collect::<rusqlite::Result<_>>()?
            };
            tx.commit()?;
            Ok(StoredAdminOverview { totals, vaults })
        })
        .await
    }
}
