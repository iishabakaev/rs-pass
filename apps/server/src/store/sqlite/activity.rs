use rs_pass_model::{DeviceId, VaultId};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::Sqlite;
use crate::store::ActivityWrite;

impl Sqlite {
    pub(in crate::store) async fn human_activity(
        &self,
        vault: VaultId,
        device: DeviceId,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        self.run(move |conn| {
            conn.query_row(
                "SELECT packet FROM human_activity WHERE vault_id=?1 AND device_id=?2",
                params![vault.as_bytes(), device.as_bytes()],
                |row| row.get(0),
            )
            .optional()
        })
        .await
    }

    pub(in crate::store) async fn write_human_activity(
        &self,
        vault: VaultId,
        device: DeviceId,
        join_version: u64,
        version: i64,
        packet: Vec<u8>,
    ) -> anyhow::Result<ActivityWrite> {
        let join_version = i64::try_from(join_version)?;
        self.run(move |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let v = vault.as_bytes();
            let d = device.as_bytes();
            let current: Option<i64> = tx.query_row(
                "SELECT join_version FROM vaults WHERE id=?1", [v], |row| row.get(0),
            ).optional()?;
            if current != Some(join_version) { return Ok(ActivityWrite::Conflict); }
            let old = tx.query_row(
                "SELECT version, packet FROM human_activity WHERE vault_id=?1 AND device_id=?2",
                params![v, d], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
            ).optional()?;
            if let Some(result) = ActivityWrite::replay(old, version, &packet) {
                return Ok(result);
            }
            tx.execute(
                "INSERT INTO human_activity(vault_id,device_id,version,packet) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(vault_id,device_id) DO UPDATE SET version=excluded.version, packet=excluded.packet",
                params![v, d, version, packet],
            )?;
            tx.commit()?;
            Ok(ActivityWrite::Latest(version))
        }).await
    }
}
