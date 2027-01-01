//! Persistent byte quota for vaults without their own override.

use rusqlite::{Connection, OptionalExtension as _};

use super::Sqlite;

impl Sqlite {
    pub(in crate::store) async fn storage_default(&self) -> anyhow::Result<Option<u64>> {
        self.read(|c| saved_quota(c)).await
    }

    pub(in crate::store) async fn set_storage_default(
        &self,
        quota: Option<u64>,
    ) -> anyhow::Result<()> {
        self.run(move |c| {
            if let Some(quota) = quota {
                c.execute(
                    "INSERT INTO admin_storage_default (id, vault_quota_bytes) VALUES (1, ?1)
                     ON CONFLICT (id) DO UPDATE SET vault_quota_bytes = excluded.vault_quota_bytes",
                    [quota],
                )?;
            } else {
                c.execute("DELETE FROM admin_storage_default WHERE id = 1", [])?;
            }
            Ok(())
        })
        .await
    }
}

fn saved_quota(c: &Connection) -> rusqlite::Result<Option<u64>> {
    c.query_row(
        "SELECT vault_quota_bytes FROM admin_storage_default WHERE id = 1",
        [],
        |r| r.get(0),
    )
    .optional()
}

pub(super) fn effective_quota(
    c: &Connection,
    vault_override: Option<u64>,
    configured: u64,
) -> rusqlite::Result<u64> {
    match vault_override {
        Some(quota) => Ok(quota),
        None => Ok(saved_quota(c)?.unwrap_or(configured)),
    }
}
