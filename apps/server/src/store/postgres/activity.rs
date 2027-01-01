use rs_pass_model::{DeviceId, VaultId};

use super::Postgres;
use crate::store::ActivityWrite;

impl Postgres {
    pub(in crate::store) async fn human_activity(
        &self,
        vault: VaultId,
        device: DeviceId,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let client = self.client().await?;
        Ok(client
            .query_opt(
                "SELECT packet FROM human_activity WHERE vault_id=$1 AND device_id=$2",
                &[&&vault.as_bytes()[..], &&device.as_bytes()[..]],
            )
            .await?
            .map(|row| row.get(0)))
    }

    pub(in crate::store) async fn write_human_activity(
        &self,
        vault: VaultId,
        device: DeviceId,
        join_version: u64,
        version: i64,
        packet: Vec<u8>,
    ) -> anyhow::Result<ActivityWrite> {
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        let v = &vault.as_bytes()[..];
        let d = &device.as_bytes()[..];
        let current = tx
            .query_opt(
                "SELECT join_version FROM vaults WHERE id=$1 FOR UPDATE",
                &[&v],
            )
            .await?
            .map(|row| row.get::<_, i64>(0));
        if current != Some(i64::try_from(join_version)?) {
            return Ok(ActivityWrite::Conflict);
        }
        let old = tx
            .query_opt(
                "SELECT version, packet FROM human_activity WHERE vault_id=$1 AND device_id=$2",
                &[&v, &d],
            )
            .await?
            .map(|row| (row.get(0), row.get(1)));
        if let Some(result) = ActivityWrite::replay(old, version, &packet) {
            return Ok(result);
        }
        tx.execute(
            "INSERT INTO human_activity(vault_id,device_id,version,packet) VALUES($1,$2,$3,$4)
             ON CONFLICT(vault_id,device_id) DO UPDATE SET version=excluded.version, packet=excluded.packet",
            &[&v, &d, &version, &packet],
        ).await?;
        tx.commit().await?;
        Ok(ActivityWrite::Latest(version))
    }
}
