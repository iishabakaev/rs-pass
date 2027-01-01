//! Serialize limit edits with vault registrations across server instances.

use super::{CREATE_VAULT_LOCK, Postgres, int, uint};

impl Postgres {
    pub(in crate::store) async fn vault_limit(&self) -> anyhow::Result<Option<u64>> {
        self.client()
            .await?
            .query_opt("SELECT max_vaults FROM admin_vault_limit WHERE id = 1", &[])
            .await?
            .as_ref()
            .map(|row| uint(row, 0))
            .transpose()
    }

    pub(in crate::store) async fn set_vault_limit(&self, limit: Option<u64>) -> anyhow::Result<()> {
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&CREATE_VAULT_LOCK])
            .await?;
        if let Some(limit) = limit {
            tx.execute(
                "INSERT INTO admin_vault_limit (id, max_vaults) VALUES (1, $1)
                 ON CONFLICT (id) DO UPDATE SET max_vaults = excluded.max_vaults",
                &[&int(limit)?],
            )
            .await?;
        } else {
            tx.execute("DELETE FROM admin_vault_limit WHERE id = 1", &[])
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}
