//! Persistent server-wide device limit; absence restores configuration.

use rusqlite::OptionalExtension as _;

use super::Sqlite;

impl Sqlite {
    pub(in crate::store) async fn device_limit(&self) -> anyhow::Result<Option<u32>> {
        self.read(|c| {
            c.query_row(
                "SELECT max_devices_per_vault FROM admin_device_limit WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()
        })
        .await
    }

    pub(in crate::store) async fn set_device_limit(
        &self,
        limit: Option<u32>,
    ) -> anyhow::Result<()> {
        self.run(move |c| {
            if let Some(limit) = limit {
                c.execute(
                    "INSERT INTO admin_device_limit (id, max_devices_per_vault) VALUES (1, ?1)
                     ON CONFLICT (id) DO UPDATE SET max_devices_per_vault = excluded.max_devices_per_vault",
                    [limit],
                )?;
            } else {
                c.execute("DELETE FROM admin_device_limit WHERE id = 1", [])?;
            }
            Ok(())
        })
        .await
    }
}
