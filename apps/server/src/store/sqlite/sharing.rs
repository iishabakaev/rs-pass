use rs_pass_model::{ShareId, VaultId};
use rs_pass_sync_proto::server::sharing::{Issue, MAX_ACTIVE, MAX_ACTIVE_ESCROWS, Parcel, Summary};
use rusqlite::{OptionalExtension as _, Row, TransactionBehavior, params};

use super::Sqlite;
use crate::store::sharing::{ShareLookup, VerifiedShare};

fn summary(row: &Row<'_>) -> rusqlite::Result<Summary> {
    Ok(Summary {
        id: ShareId::from_bytes(row.get(0)?),
        expires_ms: row.get(1)?,
        openings: row.get(2)?,
        delay_ms: row.get(3)?,
        ready_ms: row.get(4)?,
        escrow: row.get(5)?,
    })
}

impl Sqlite {
    pub(in crate::store) async fn issue_share(
        &self,
        vault: VaultId,
        now: u64,
        issue: Issue,
    ) -> anyhow::Result<bool> {
        self.run(move |connection| {
            let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "DELETE FROM snapshot_shares WHERE vault_id = ?1 AND expires_ms <= ?2",
                params![vault.as_bytes(), now],
            )?;
            let inserted = tx.execute(
                "INSERT INTO snapshot_shares
                    (vault_id, id, verifier, expires_ms, openings, delay_ms, ciphertext, wrapped_key, escrow_signer)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9
                 WHERE (SELECT COUNT(*) FROM snapshot_shares WHERE vault_id = ?1) < ?10
                   AND (?9 IS NULL OR (SELECT COUNT(*) FROM snapshot_shares
                       WHERE vault_id = ?1 AND escrow_signer IS NOT NULL) < ?11)
                 ON CONFLICT (vault_id, id) DO NOTHING",
                params![
                    vault.as_bytes(), issue.id.as_bytes(), issue.verifier,
                    now + issue.lifetime_ms, issue.openings, issue.delay_ms,
                    issue.parcel.ciphertext, issue.parcel.wrapped_key, issue.escrow_signer, MAX_ACTIVE, MAX_ACTIVE_ESCROWS
                ],
            )?;
            tx.commit()?;
            Ok(inserted == 1)
        })
        .await
    }

    pub(in crate::store) async fn list_shares(
        &self,
        vault: VaultId,
        now: u64,
    ) -> anyhow::Result<Vec<Summary>> {
        self.read(move |c| {
            c.prepare(
                "SELECT id, expires_ms, openings, delay_ms, ready_ms, escrow_signer IS NOT NULL FROM snapshot_shares
                       WHERE vault_id = ?1 AND expires_ms > ?2 AND ciphertext IS NOT NULL
                       ORDER BY expires_ms, id",
            )?
            .query_map(params![vault.as_bytes(), now], summary)?
            .collect()
        })
        .await
    }

    pub(in crate::store) async fn revoke_share(&self, s: ShareLookup) -> anyhow::Result<bool> {
        self.run(move |c| {
            Ok(c.execute(
                "DELETE FROM snapshot_shares WHERE vault_id = ?1 AND id = ?2 AND expires_ms > ?3",
                params![s.vault.as_bytes(), s.id.as_bytes(), s.now],
            )? == 1)
        })
        .await
    }

    pub(in crate::store) async fn share_verifier(
        &self,
        s: ShareLookup,
    ) -> anyhow::Result<Option<[u8; 32]>> {
        self.read(move |c| {
            c.query_row(
                "SELECT verifier FROM snapshot_shares
                 WHERE vault_id = ?1 AND id = ?2 AND expires_ms > ?3 AND ciphertext IS NOT NULL",
                params![s.vault.as_bytes(), s.id.as_bytes(), s.now],
                |r| r.get(0),
            )
            .optional()
        })
        .await
    }

    pub(in crate::store) async fn request_share(
        &self,
        share: VerifiedShare,
    ) -> anyhow::Result<Option<Summary>> {
        let s = share.lookup;
        self.run(move |c| {
            c.query_row(
                "UPDATE snapshot_shares SET ready_ms = COALESCE(ready_ms, ?3 + delay_ms)
                 WHERE vault_id = ?1 AND id = ?2 AND expires_ms > ?3 AND verifier = ?4
                   AND wrapped_key IS NOT NULL AND COALESCE(ready_ms, ?3 + delay_ms) < expires_ms
                 RETURNING id, expires_ms, openings, delay_ms, ready_ms, escrow_signer IS NOT NULL",
                params![s.vault.as_bytes(), s.id.as_bytes(), s.now, share.verifier],
                summary,
            )
            .optional()
        })
        .await
    }

    pub(in crate::store) async fn escrow_signer(
        &self,
        s: ShareLookup,
    ) -> anyhow::Result<Option<[u8; 32]>> {
        self.read(move |c| {
            c.query_row(
                "SELECT escrow_signer FROM snapshot_shares
                 WHERE vault_id = ?1 AND id = ?2 AND expires_ms > ?3 AND escrow_signer IS NOT NULL",
                params![s.vault.as_bytes(), s.id.as_bytes(), s.now],
                |r| r.get(0),
            )
            .optional()
        })
        .await
    }

    pub(in crate::store) async fn refresh_escrow(
        &self,
        share: VerifiedShare,
        parcel: Parcel,
    ) -> anyhow::Result<bool> {
        let s = share.lookup;
        self.run(move |c| {
            Ok(c.execute(
                "UPDATE snapshot_shares SET ciphertext = ?5, wrapped_key = ?6
                 WHERE vault_id = ?1 AND id = ?2 AND expires_ms > ?3 AND escrow_signer = ?4",
                params![
                    s.vault.as_bytes(),
                    s.id.as_bytes(),
                    s.now,
                    share.verifier,
                    parcel.ciphertext,
                    parcel.wrapped_key
                ],
            )? == 1)
        })
        .await
    }

    pub(in crate::store) async fn deliver_share(
        &self,
        share: VerifiedShare,
        emergency: bool,
    ) -> anyhow::Result<Option<Parcel>> {
        let s = share.lookup;
        self.run(move |c| {
            let sql = if emergency {
                "UPDATE snapshot_shares SET openings = openings
                 WHERE vault_id = ?1 AND id = ?2 AND expires_ms > ?3 AND verifier = ?4
                   AND wrapped_key IS NOT NULL AND ready_ms <= ?3
                 RETURNING ciphertext, wrapped_key"
            } else {
                "UPDATE snapshot_shares SET openings = openings - 1
                 WHERE vault_id = ?1 AND id = ?2 AND expires_ms > ?3 AND verifier = ?4
                   AND delay_ms = 0 AND ciphertext IS NOT NULL AND openings > 0
                 RETURNING ciphertext, wrapped_key"
            };
            c.query_row(
                sql,
                params![s.vault.as_bytes(), s.id.as_bytes(), s.now, share.verifier],
                |r| {
                    Ok(Parcel {
                        ciphertext: r.get(0)?,
                        wrapped_key: r.get(1)?,
                    })
                },
            )
            .optional()
        })
        .await
    }
}
