use rs_pass_model::{ShareId, VaultId};
use rs_pass_sync_proto::server::sharing::{Issue, MAX_ACTIVE, MAX_ACTIVE_ESCROWS, Parcel, Summary};
use tokio_postgres::Row;

use super::{Postgres, bytes, int, uint};
use crate::store::sharing::{ShareLookup, VerifiedShare};

fn summary(row: &Row) -> anyhow::Result<Summary> {
    Ok(Summary {
        id: ShareId::from_bytes(bytes(row, 0)?),
        expires_ms: uint(row, 1)?,
        openings: u32::try_from(uint(row, 2)?)?,
        delay_ms: uint(row, 3)?,
        ready_ms: row
            .try_get::<_, Option<i64>>(4)?
            .map(u64::try_from)
            .transpose()?,
        escrow: row.try_get(5)?,
    })
}

impl Postgres {
    pub(in crate::store) async fn issue_share(
        &self,
        vault: VaultId,
        now: u64,
        issue: Issue,
    ) -> anyhow::Result<bool> {
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        let vault = vault.as_bytes().as_slice();
        if tx
            .query_opt("SELECT 1 FROM vaults WHERE id = $1 FOR UPDATE", &[&vault])
            .await?
            .is_none()
        {
            return Ok(false);
        }
        tx.execute(
            "DELETE FROM snapshot_shares WHERE vault_id = $1 AND expires_ms <= $2",
            &[&vault, &int(now)?],
        )
        .await?;
        let inserted = tx
            .execute(
                "INSERT INTO snapshot_shares
                (vault_id, id, verifier, expires_ms, openings, delay_ms, ciphertext, wrapped_key, escrow_signer)
             SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9
             WHERE (SELECT COUNT(*) FROM snapshot_shares WHERE vault_id = $1) < $10
                   AND ($9::bytea IS NULL OR (SELECT COUNT(*) FROM snapshot_shares
                       WHERE vault_id = $1 AND escrow_signer IS NOT NULL) < $11)
             ON CONFLICT (vault_id, id) DO NOTHING",
                &[
                    &vault,
                    &issue.id.as_bytes().as_slice(),
                    &issue.verifier.as_slice(),
                    &int(now + issue.lifetime_ms)?,
                    &i64::from(issue.openings),
                    &int(issue.delay_ms)?,
                    &issue.parcel.ciphertext,
                    &issue.parcel.wrapped_key,
                    &issue.escrow_signer.as_ref().map(<[u8; 32]>::as_slice),
                    &MAX_ACTIVE,
                    &MAX_ACTIVE_ESCROWS,
                ],
            )
            .await?;
        tx.commit().await?;
        Ok(inserted == 1)
    }

    pub(in crate::store) async fn list_shares(
        &self,
        vault: VaultId,
        now: u64,
    ) -> anyhow::Result<Vec<Summary>> {
        let rows = self
            .client()
            .await?
            .query(
                "SELECT id, expires_ms, openings, delay_ms, ready_ms, escrow_signer IS NOT NULL FROM snapshot_shares
             WHERE vault_id = $1 AND expires_ms > $2 AND ciphertext IS NOT NULL
             ORDER BY expires_ms, id",
                &[&vault.as_bytes().as_slice(), &int(now)?],
            )
            .await?;
        rows.iter().map(summary).collect()
    }

    pub(in crate::store) async fn revoke_share(&self, s: ShareLookup) -> anyhow::Result<bool> {
        Ok(self
            .client()
            .await?
            .execute(
                "DELETE FROM snapshot_shares WHERE vault_id = $1 AND id = $2 AND expires_ms > $3",
                &[
                    &s.vault.as_bytes().as_slice(),
                    &s.id.as_bytes().as_slice(),
                    &int(s.now)?,
                ],
            )
            .await?
            == 1)
    }

    pub(in crate::store) async fn share_verifier(
        &self,
        s: ShareLookup,
    ) -> anyhow::Result<Option<[u8; 32]>> {
        self.client()
            .await?
            .query_opt(
                "SELECT verifier FROM snapshot_shares
             WHERE vault_id = $1 AND id = $2 AND expires_ms > $3 AND ciphertext IS NOT NULL",
                &[
                    &s.vault.as_bytes().as_slice(),
                    &s.id.as_bytes().as_slice(),
                    &int(s.now)?,
                ],
            )
            .await?
            .as_ref()
            .map(|row| bytes(row, 0))
            .transpose()
    }

    pub(in crate::store) async fn request_share(
        &self,
        share: VerifiedShare,
    ) -> anyhow::Result<Option<Summary>> {
        let s = share.lookup;
        self.client()
            .await?
            .query_opt(
                "UPDATE snapshot_shares SET ready_ms = COALESCE(ready_ms, $3 + delay_ms)
             WHERE vault_id = $1 AND id = $2 AND expires_ms > $3 AND verifier = $4
               AND wrapped_key IS NOT NULL AND COALESCE(ready_ms, $3 + delay_ms) < expires_ms
             RETURNING id, expires_ms, openings, delay_ms, ready_ms, escrow_signer IS NOT NULL",
                &[
                    &s.vault.as_bytes().as_slice(),
                    &s.id.as_bytes().as_slice(),
                    &int(s.now)?,
                    &share.verifier.as_slice(),
                ],
            )
            .await?
            .as_ref()
            .map(summary)
            .transpose()
    }

    pub(in crate::store) async fn escrow_signer(
        &self,
        s: ShareLookup,
    ) -> anyhow::Result<Option<[u8; 32]>> {
        self.client()
            .await?
            .query_opt(
                "SELECT escrow_signer FROM snapshot_shares
             WHERE vault_id = $1 AND id = $2 AND expires_ms > $3 AND escrow_signer IS NOT NULL",
                &[
                    &s.vault.as_bytes().as_slice(),
                    &s.id.as_bytes().as_slice(),
                    &int(s.now)?,
                ],
            )
            .await?
            .as_ref()
            .map(|row| bytes(row, 0))
            .transpose()
    }

    pub(in crate::store) async fn refresh_escrow(
        &self,
        share: VerifiedShare,
        parcel: Parcel,
    ) -> anyhow::Result<bool> {
        let s = share.lookup;
        Ok(self
            .client()
            .await?
            .execute(
                "UPDATE snapshot_shares SET ciphertext = $5, wrapped_key = $6
             WHERE vault_id = $1 AND id = $2 AND expires_ms > $3 AND escrow_signer = $4",
                &[
                    &s.vault.as_bytes().as_slice(),
                    &s.id.as_bytes().as_slice(),
                    &int(s.now)?,
                    &share.verifier.as_slice(),
                    &parcel.ciphertext,
                    &parcel.wrapped_key,
                ],
            )
            .await?
            == 1)
    }

    pub(in crate::store) async fn deliver_share(
        &self,
        share: VerifiedShare,
        emergency: bool,
    ) -> anyhow::Result<Option<Parcel>> {
        let s = share.lookup;
        let sql = if emergency {
            "UPDATE snapshot_shares SET openings = openings
             WHERE vault_id = $1 AND id = $2 AND expires_ms > $3 AND verifier = $4
               AND wrapped_key IS NOT NULL AND ready_ms <= $3
             RETURNING ciphertext, wrapped_key"
        } else {
            "UPDATE snapshot_shares SET openings = openings - 1
             WHERE vault_id = $1 AND id = $2 AND expires_ms > $3 AND verifier = $4
               AND delay_ms = 0 AND ciphertext IS NOT NULL AND openings > 0
             RETURNING ciphertext, wrapped_key"
        };
        self.client()
            .await?
            .query_opt(
                sql,
                &[
                    &s.vault.as_bytes().as_slice(),
                    &s.id.as_bytes().as_slice(),
                    &int(s.now)?,
                    &share.verifier.as_slice(),
                ],
            )
            .await?
            .map(|r| {
                Ok(Parcel {
                    ciphertext: r.try_get(0)?,
                    wrapped_key: r.try_get(1)?,
                })
            })
            .transpose()
    }
}
