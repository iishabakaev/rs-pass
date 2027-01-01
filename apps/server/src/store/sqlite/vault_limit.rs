//! Persistent server-wide vault count limit; absence restores configuration.

use rusqlite::OptionalExtension as _;

use super::Sqlite;

impl Sqlite {
    pub(in crate::store) async fn vault_limit(&self) -> anyhow::Result<Option<u64>> {
        self.read(|c| {
            c.query_row(
                "SELECT max_vaults FROM admin_vault_limit WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()
        })
        .await
    }

    pub(in crate::store) async fn set_vault_limit(&self, limit: Option<u64>) -> anyhow::Result<()> {
        self.run(move |c| {
            if let Some(limit) = limit {
                c.execute(
                    "INSERT INTO admin_vault_limit (id, max_vaults) VALUES (1, ?1)
                     ON CONFLICT (id) DO UPDATE SET max_vaults = excluded.max_vaults",
                    [limit],
                )?;
            } else {
                c.execute("DELETE FROM admin_vault_limit WHERE id = 1", [])?;
            }
            Ok(())
        })
        .await
    }
}
