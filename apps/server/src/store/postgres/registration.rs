//! One persistent registration override shared by all server instances.

use super::{Postgres, bytes};
use crate::registration::Registration;

impl Postgres {
    pub(in crate::store) async fn registration(&self) -> anyhow::Result<Registration> {
        let row = self
            .client()
            .await?
            .query_opt(
                "SELECT token_hash FROM admin_registration WHERE id = 1",
                &[],
            )
            .await?;
        let Some(row) = row else {
            return Ok(Registration::Config);
        };
        let hash: Option<Vec<u8>> = row.try_get(0)?;
        Ok(if hash.is_some() {
            Registration::Token(bytes(&row, 0)?)
        } else {
            Registration::Open
        })
    }

    pub(in crate::store) async fn set_registration(
        &self,
        policy: Registration,
    ) -> anyhow::Result<()> {
        let client = self.client().await?;
        match policy {
            Registration::Config => {
                client
                    .execute("DELETE FROM admin_registration WHERE id = 1", &[])
                    .await?;
            }
            Registration::Open | Registration::Token(_) => {
                let hash = match policy {
                    Registration::Token(hash) => Some(hash.to_vec()),
                    _ => None,
                };
                client
                    .execute(
                        "INSERT INTO admin_registration (id, token_hash) VALUES (1, $1)
                     ON CONFLICT (id) DO UPDATE SET token_hash = excluded.token_hash",
                        &[&hash],
                    )
                    .await?;
            }
        }
        Ok(())
    }
}
