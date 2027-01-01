use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::{Cursor, frame_cursor, server::Head};

use super::{Postgres, bytes, device_row, frame_at, head, int, uint};
use crate::store::Prune;

pub(super) async fn base(
    c: &impl tokio_postgres::GenericClient,
    vault: VaultId,
    device: DeviceId,
) -> anyhow::Result<Option<Head>> {
    c.query_opt(
        "SELECT seq,hash FROM log_bases WHERE vault_id=$1 AND device_id=$2",
        &[&&vault.as_bytes()[..], &&device.as_bytes()[..]],
    )
    .await?
    .as_ref()
    .map(|row| head(row, 0))
    .transpose()
}

async fn inventory(
    c: &impl tokio_postgres::GenericClient,
    vault: VaultId,
) -> anyhow::Result<Vec<(DeviceId, Vec<u8>)>> {
    c.query(
        "SELECT device_id,cert FROM devices WHERE vault_id=$1 ORDER BY device_id",
        &[&&vault.as_bytes()[..]],
    )
    .await?
    .iter()
    .map(|r| Ok((DeviceId::from_bytes(bytes(r, 0)?), r.try_get(1)?)))
    .collect()
}

impl Postgres {
    pub(in crate::store) async fn retained_checkpoint(
        &self,
        vault: VaultId,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                "SELECT proof FROM retained_checkpoints WHERE vault_id=$1",
                &[&&vault.as_bytes()[..]],
            )
            .await?;
        row.as_ref()
            .map(|row| row.try_get(0))
            .transpose()
            .map_err(Into::into)
    }
    pub(in crate::store) async fn enrolled(
        &self,
        vault: VaultId,
    ) -> anyhow::Result<Vec<(DeviceId, Vec<u8>)>> {
        inventory(&**self.client().await?, vault).await
    }

    pub(in crate::store) async fn prune(&self, request: Prune) -> anyhow::Result<bool> {
        let mut c = self.client().await?;
        let tx = c.transaction().await?;
        if !prune_in(&tx, &request).await? {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }
}

async fn prune_in(tx: &tokio_postgres::Transaction<'_>, p: &Prune) -> anyhow::Result<bool> {
    let (v, d) = (&p.vault.as_bytes()[..], &p.device.as_bytes()[..]);
    let version = tx
        .query_opt(
            "SELECT join_version FROM vaults WHERE id=$1 FOR UPDATE",
            &[&v],
        )
        .await?;
    let version = version.as_ref().map(|row| uint(row, 0)).transpose()?;
    if version != Some(p.join_version)
        || inventory(tx, p.vault).await? != p.enrolled
        || device_row(tx, p.vault, p.device)
            .await?
            .is_none_or(|row| row.head != p.expected)
        || p.cut.seq < 2
        || p.cut.seq > p.expected.seq
        || base(tx, p.vault, p.device)
            .await?
            .is_some_and(|base| base.seq >= p.cut.seq)
    {
        return Ok(false);
    }
    let raw = frame_at(tx, p.vault, p.device, p.cut.seq).await?;
    if raw
        .as_ref()
        .and_then(|raw| frame_cursor(raw, p.cut.seq).ok())
        != Some(Cursor::from(p.cut))
    {
        return Ok(false);
    }
    let cut = int(p.cut.seq)?;
    for row in tx
        .query(
            "SELECT device_id,seq,hash FROM log_bases WHERE vault_id=$1",
            &[&v],
        )
        .await?
    {
        let device = DeviceId::from_bytes(bytes(&row, 0)?);
        if !p.covers(&device, head(&row, 1)?) {
            return Ok(false);
        }
    }
    let removed: i64 = tx.query_one(
        "SELECT COALESCE(SUM(octet_length(frame)),0) FROM frames WHERE vault_id=$1 AND device_id=$2 AND seq BETWEEN 2 AND $3",
        &[&v,&d,&cut],
    ).await?.try_get(0)?;
    let old: i64 = tx
        .query_opt(
            "SELECT octet_length(proof)::BIGINT FROM retained_checkpoints WHERE vault_id=$1",
            &[&v],
        )
        .await?
        .as_ref()
        .map(|row| row.try_get(0))
        .transpose()?
        .unwrap_or(0);
    let new = i64::try_from(p.proof.len())?;
    if removed.saturating_add(old) <= new {
        return Ok(false);
    }
    tx.execute(
        "INSERT INTO retained_checkpoints(vault_id,proof) VALUES($1,$2)
        ON CONFLICT(vault_id) DO UPDATE SET proof=excluded.proof",
        &[&v, &p.proof],
    )
    .await?;
    tx.execute(
        "INSERT INTO log_bases(vault_id,device_id,seq,hash) VALUES($1,$2,$3,$4)
         ON CONFLICT(vault_id,device_id) DO UPDATE SET seq=excluded.seq,hash=excluded.hash",
        &[&v, &d, &cut, &&p.cut.hash[..]],
    )
    .await?;
    tx.execute(
        "DELETE FROM frames WHERE vault_id=$1 AND device_id=$2 AND seq BETWEEN 2 AND $3",
        &[&v, &d, &cut],
    )
    .await?;
    tx.execute(
        "UPDATE vaults SET bytes=bytes-$2-$3+$4 WHERE id=$1",
        &[&v, &removed, &old, &new],
    )
    .await?;
    Ok(true)
}
