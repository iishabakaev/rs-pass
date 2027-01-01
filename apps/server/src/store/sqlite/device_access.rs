//! Relay-local device restrictions and operator metadata, separate from certificates.

use rs_pass_model::{DeviceId, VaultId};
use rusqlite::params;

use super::Sqlite;
use crate::store::admin::AdminDevice;

impl Sqlite {
    pub(in crate::store) async fn device_blocked(
        &self,
        vault: VaultId,
        device: DeviceId,
    ) -> anyhow::Result<bool> {
        self.read(move |c| {
            c.query_row(
                "SELECT EXISTS (SELECT 1 FROM devices
                 WHERE vault_id = ?1 AND device_id = ?2 AND server_blocked = 1)",
                params![vault.as_bytes(), device.as_bytes()],
                |row| row.get(0),
            )
        })
        .await
    }

    pub(in crate::store) async fn set_device_blocked(
        &self,
        vault: VaultId,
        device: DeviceId,
        blocked: bool,
    ) -> anyhow::Result<bool> {
        self.run(move |c| {
            Ok(c.execute(
                "UPDATE devices SET server_blocked = ?3 WHERE vault_id = ?1 AND device_id = ?2",
                params![vault.as_bytes(), device.as_bytes(), blocked],
            )? > 0)
        })
        .await
    }

    pub(in crate::store) async fn admin_devices(
        &self,
        vault: VaultId,
        after: Option<DeviceId>,
    ) -> anyhow::Result<Option<Vec<AdminDevice>>> {
        self.read(move |c| {
            let tx = c.transaction()?;
            let exists: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM vaults WHERE id = ?1)",
                [vault.as_bytes()],
                |row| row.get(0),
            )?;
            if !exists {
                return Ok(None);
            }
            let devices = {
                let mut query = tx.prepare(
                    "SELECT device_id, server_blocked, cert FROM devices
                     WHERE vault_id = ?1 AND device_id > COALESCE(?2, x'')
                     ORDER BY device_id LIMIT 101",
                )?;
                let after = after.map(|id| *id.as_bytes());
                query
                    .query_map(params![vault.as_bytes(), after], |row| {
                        Ok(AdminDevice {
                            id: DeviceId::from_bytes(row.get(0)?),
                            blocked: row.get(1)?,
                            cert: row.get(2)?,
                        })
                    })?
                    .collect::<rusqlite::Result<_>>()?
            };
            tx.commit()?;
            Ok(Some(devices))
        })
        .await
    }
}
