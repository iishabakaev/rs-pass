//! Administration metadata and persistent sync activity.

use rs_pass_model::VaultId;
use tokio_postgres::IsolationLevel;

use super::{Postgres, bytes, int, uint};
use crate::store::admin::{AdminTotals, AdminVault, StoredAdminOverview};

impl Postgres {
    pub(in crate::store) async fn set_quota(
        &self,
        vault: VaultId,
        bytes: Option<u64>,
    ) -> anyhow::Result<bool> {
        let bytes = bytes.map(int).transpose()?;
        Ok(self
            .client()
            .await?
            .execute(
                "UPDATE vaults SET quota_bytes = $2 WHERE id = $1",
                &[&vault.as_bytes().as_slice(), &bytes],
            )
            .await?
            > 0)
    }

    pub(in crate::store) async fn revoke_sessions(&self, vault: VaultId) -> anyhow::Result<bool> {
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        let id = &vault.as_bytes().as_slice();
        let exists: bool = tx
            .query_one("SELECT EXISTS (SELECT 1 FROM vaults WHERE id = $1)", &[id])
            .await?
            .get(0);
        if exists {
            tx.execute("DELETE FROM sessions WHERE vault_id = $1", &[id])
                .await?;
        }
        tx.commit().await?;
        Ok(exists)
    }

    pub(in crate::store) async fn record_sync(
        &self,
        vault: VaultId,
        at_ms: u64,
    ) -> anyhow::Result<()> {
        self.client()
            .await?
            .execute(
                "WITH available AS (
                     SELECT id FROM vaults WHERE id = $1 FOR UPDATE SKIP LOCKED
                 )
                 UPDATE vaults SET last_sync_ms = $2 FROM available
                 WHERE vaults.id = available.id
                 AND (last_sync_ms IS NULL OR last_sync_ms < $2)",
                &[&vault.as_bytes().as_slice(), &int(at_ms)?],
            )
            .await?;
        Ok(())
    }

    pub(in crate::store) async fn admin_overview(
        &self,
        after: Option<VaultId>,
        now_ms: u64,
    ) -> anyhow::Result<StoredAdminOverview> {
        let mut client = self.client().await?;
        let tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await?;
        let now_ms = int(now_ms)?;
        let row = tx
            .query_one(
                "SELECT COUNT(*), COALESCE(SUM(bytes), 0)::bigint,
                 COALESCE(SUM(octet_length(join_cbor)), 0)::bigint,
                 (SELECT COUNT(*) FROM devices),
                 (SELECT COUNT(*) FROM sessions
                  JOIN vaults ON vaults.id = sessions.vault_id WHERE expires_ms >= $1)
                 FROM vaults",
                &[&now_ms],
            )
            .await?;
        let totals = AdminTotals {
            vaults: uint(&row, 0)?,
            stored_bytes: uint(&row, 1)?.saturating_add(uint(&row, 2)?),
            devices: uint(&row, 3)?,
            active_sessions: uint(&row, 4)?,
        };
        let after = after.as_ref().map(|id| &id.as_bytes()[..]);
        let rows = tx
            .query(
                "WITH page AS (
                     SELECT id, bytes, octet_length(join_cbor)::bigint AS join_bytes,
                     last_sync_ms, quota_bytes FROM vaults
                     WHERE id > COALESCE($1::bytea, ''::bytea) ORDER BY id LIMIT 101
                 ), device_counts AS (
                     SELECT vault_id, COUNT(*) AS n FROM devices
                     WHERE vault_id IN (SELECT id FROM page) GROUP BY vault_id
                 ), session_counts AS (
                     SELECT vault_id, COUNT(*) AS n FROM sessions
                     WHERE expires_ms >= $2 AND vault_id IN (SELECT id FROM page)
                     GROUP BY vault_id
                 )
                 SELECT page.id, page.bytes, page.join_bytes,
                 COALESCE(device_counts.n, 0), COALESCE(session_counts.n, 0), page.last_sync_ms, page.quota_bytes
                 FROM page LEFT JOIN device_counts ON device_counts.vault_id = page.id
                 LEFT JOIN session_counts ON session_counts.vault_id = page.id
                 ORDER BY page.id",
                &[&after, &now_ms],
            )
            .await?;
        let vaults = rows
            .iter()
            .map(|row| {
                Ok(AdminVault {
                    id: VaultId::from_bytes(bytes(row, 0)?),
                    stored_bytes: uint(row, 1)?.saturating_add(uint(row, 2)?),
                    devices: uint(row, 3)?,
                    active_sessions: uint(row, 4)?,
                    quota_bytes: row
                        .try_get::<_, Option<i64>>(6)?
                        .map(u64::try_from)
                        .transpose()?,
                    last_sync_ms: row
                        .try_get::<_, Option<i64>>(5)?
                        .map(u64::try_from)
                        .transpose()?,
                })
            })
            .collect::<anyhow::Result<_>>()?;
        tx.commit().await?;
        Ok(StoredAdminOverview { totals, vaults })
    }
}
