//! One persistent registration override shared by all server instances.

use rusqlite::OptionalExtension as _;

use super::Sqlite;
use crate::registration::Registration;

impl Sqlite {
    pub(in crate::store) async fn registration(&self) -> anyhow::Result<Registration> {
        self.read(|c| {
            let hash: Option<Option<[u8; 32]>> = c
                .query_row(
                    "SELECT token_hash FROM admin_registration WHERE id = 1",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(match hash {
                None => Registration::Config,
                Some(None) => Registration::Open,
                Some(Some(hash)) => Registration::Token(hash),
            })
        })
        .await
    }

    pub(in crate::store) async fn set_registration(
        &self,
        policy: Registration,
    ) -> anyhow::Result<()> {
        self.run(move |c| {
            match policy {
                Registration::Config => {
                    c.execute("DELETE FROM admin_registration WHERE id = 1", [])?;
                }
                Registration::Open | Registration::Token(_) => {
                    let hash = match policy {
                        Registration::Token(hash) => Some(hash),
                        _ => None,
                    };
                    c.execute(
                        "INSERT INTO admin_registration (id, token_hash) VALUES (1, ?1)
                         ON CONFLICT (id) DO UPDATE SET token_hash = excluded.token_hash",
                        [hash],
                    )?;
                }
            }
            Ok(())
        })
        .await
    }
}
