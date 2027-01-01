//! Persistent byte quota without acquiring vault or child-row locks.

use super::{Postgres, int, uint};

impl Postgres {
    pub(in crate::store) async fn storage_default(&self) -> anyhow::Result<Option<u64>> {
        saved_quota(&**self.client().await?).await
    }

    pub(in crate::store) async fn set_storage_default(
        &self,
        quota: Option<u64>,
    ) -> anyhow::Result<()> {
        let client = self.client().await?;
        if let Some(quota) = quota {
            client
                .execute(
                    "INSERT INTO admin_storage_default (id, vault_quota_bytes) VALUES (1, $1)
                     ON CONFLICT (id) DO UPDATE SET vault_quota_bytes = excluded.vault_quota_bytes",
                    &[&int(quota)?],
                )
                .await?;
        } else {
            client
                .execute("DELETE FROM admin_storage_default WHERE id = 1", &[])
                .await?;
        }
        Ok(())
    }
}

async fn saved_quota(c: &impl tokio_postgres::GenericClient) -> anyhow::Result<Option<u64>> {
    c.query_opt(
        "SELECT vault_quota_bytes FROM admin_storage_default WHERE id = 1",
        &[],
    )
    .await?
    .as_ref()
    .map(|row| uint(row, 0))
    .transpose()
}

pub(super) async fn effective_quota(
    c: &impl tokio_postgres::GenericClient,
    vault_override: Option<u64>,
    configured: u64,
) -> anyhow::Result<u64> {
    match vault_override {
        Some(quota) => Ok(quota),
        None => Ok(saved_quota(c).await?.unwrap_or(configured)),
    }
}
