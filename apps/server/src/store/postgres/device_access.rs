//! Relay-local device restrictions and operator metadata, separate from certificates.

use rs_pass_model::{DeviceId, VaultId};
use tokio_postgres::IsolationLevel;

use super::{Postgres, bytes};
use crate::store::admin::AdminDevice;

impl Postgres {
    pub(in crate::store) async fn device_blocked(
        &self,
        vault: VaultId,
        device: DeviceId,
    ) -> anyhow::Result<bool> {
        Ok(self
            .client()
            .await?
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM devices
                 WHERE vault_id = $1 AND device_id = $2 AND server_blocked)",
                &[&vault.as_bytes().as_slice(), &device.as_bytes().as_slice()],
            )
            .await?
            .try_get(0)?)
    }

    pub(in crate::store) async fn set_device_blocked(
        &self,
        vault: VaultId,
        device: DeviceId,
        blocked: bool,
    ) -> anyhow::Result<bool> {
        // Lock only this device row. Taking its vault lock as well would invert deletion.
        Ok(self
            .client()
            .await?
            .execute(
                "UPDATE devices SET server_blocked = $3 WHERE vault_id = $1 AND device_id = $2",
                &[
                    &vault.as_bytes().as_slice(),
                    &device.as_bytes().as_slice(),
                    &blocked,
                ],
            )
            .await?
            > 0)
    }

    pub(in crate::store) async fn admin_devices(
        &self,
        vault: VaultId,
        after: Option<DeviceId>,
    ) -> anyhow::Result<Option<Vec<AdminDevice>>> {
        let mut client = self.client().await?;
        let tx = client
            .build_transaction()
            .isolation_level(IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await?;
        let vault = vault.as_bytes().as_slice();
        let exists: bool = tx
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM vaults WHERE id = $1)",
                &[&vault],
            )
            .await?
            .try_get(0)?;
        if !exists {
            return Ok(None);
        }
        let after = after.as_ref().map(|id| id.as_bytes().as_slice());
        let rows = tx
            .query(
                "SELECT device_id, server_blocked, cert FROM devices
                 WHERE vault_id = $1 AND device_id > COALESCE($2::bytea, ''::bytea)
                 ORDER BY device_id LIMIT 101",
                &[&vault, &after],
            )
            .await?;
        let devices = rows
            .iter()
            .map(|row| {
                Ok(AdminDevice {
                    id: DeviceId::from_bytes(bytes(row, 0)?),
                    blocked: row.try_get(1)?,
                    cert: row.try_get(2)?,
                })
            })
            .collect::<anyhow::Result<_>>()?;
        tx.commit().await?;
        Ok(Some(devices))
    }
}
