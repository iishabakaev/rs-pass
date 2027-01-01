//! Persistent device limit without acquiring vault or child-row locks.

use anyhow::Context as _;

use super::{Postgres, int, uint};

impl Postgres {
    pub(in crate::store) async fn device_limit(&self) -> anyhow::Result<Option<u32>> {
        self.client()
            .await?
            .query_opt(
                "SELECT max_devices_per_vault FROM admin_device_limit WHERE id = 1",
                &[],
            )
            .await?
            .as_ref()
            .map(|row| uint(row, 0))
            .transpose()?
            .map(u32::try_from)
            .transpose()
            .context("stored device limit")
    }

    pub(in crate::store) async fn set_device_limit(
        &self,
        limit: Option<u32>,
    ) -> anyhow::Result<()> {
        let client = self.client().await?;
        if let Some(limit) = limit {
            client
                .execute(
                    "INSERT INTO admin_device_limit (id, max_devices_per_vault) VALUES (1, $1)
                     ON CONFLICT (id) DO UPDATE SET max_devices_per_vault = excluded.max_devices_per_vault",
                    &[&int(u64::from(limit))?],
                )
                .await?;
        } else {
            client
                .execute("DELETE FROM admin_device_limit WHERE id = 1", &[])
                .await?;
        }
        Ok(())
    }
}
