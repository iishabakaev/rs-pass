use rs_pass_model::DeviceId;

use super::{Postgres, bytes, device_row, head, int, retention::base, storage_default, uint};
use crate::store::{RegisterDevice, SeedLog};

impl Postgres {
    pub(in crate::store) async fn seed_log(&self, seed: SeedLog) -> anyhow::Result<bool> {
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        if !seed_in(&tx, &seed).await? {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }
}

async fn seed_in(tx: &tokio_postgres::Transaction<'_>, s: &SeedLog) -> anyhow::Result<bool> {
    let (v, d) = (&s.vault.as_bytes()[..], &s.device.as_bytes()[..]);
    let Some(vault) = tx.query_opt(
        "SELECT join_version,vault_seq,bytes,octet_length(join_cbor)::BIGINT,quota_bytes FROM vaults WHERE id=$1 FOR UPDATE",
        &[&v],
    ).await? else { return Ok(false); };
    if uint(&vault, 0)? != s.join_version {
        return Ok(false);
    }
    if let Some(old) = base(tx, s.vault, s.device).await? {
        return Ok(old == s.base);
    }
    if super::super::register_device_in(tx, s.vault, s.device, &s.cert, s.device_limit).await?
        == RegisterDevice::Limit
    {
        return Ok(false);
    }
    let Some(row) = device_row(tx, s.vault, s.device).await? else {
        return Ok(false);
    };
    if row.cert != s.cert || (row.head.seq != 0 && row.head != s.first_cursor) {
        return Ok(false);
    }
    for prior in tx
        .query(
            "SELECT device_id,seq,hash FROM log_bases WHERE vault_id=$1",
            &[&v],
        )
        .await?
    {
        if !s.covers(&DeviceId::from_bytes(bytes(&prior, 0)?), head(&prior, 1)?) {
            return Ok(false);
        }
    }
    let old = tx
        .query_opt(
            "SELECT octet_length(proof)::BIGINT FROM retained_checkpoints WHERE vault_id=$1",
            &[&v],
        )
        .await?
        .as_ref()
        .map(|row| uint(row, 0))
        .transpose()?
        .unwrap_or(0);
    let cost = uint(&vault, 2)?
        .saturating_sub(old)
        .saturating_add(s.proof.len() as u64)
        .saturating_add(if row.head.seq == 0 {
            s.first.len() as u64
        } else {
            0
        });
    let quota = vault
        .try_get::<_, Option<i64>>(4)?
        .map(u64::try_from)
        .transpose()?;
    if cost.saturating_add(uint(&vault, 3)?)
        > storage_default::effective_quota(tx, quota, s.quota).await?
    {
        return Ok(false);
    }
    let mut sequence = uint(&vault, 1)?;
    if row.head.seq == 0 {
        sequence += 1;
        let no_item: &[u8] = &[];
        tx.execute("INSERT INTO frames(vault_id,device_id,seq,vault_seq,frame,item_id) VALUES($1,$2,1,$3,$4,$5)",
            &[&v,&d,&int(sequence)?,&s.first,&no_item]).await?;
    }
    tx.execute(
        "INSERT INTO log_bases(vault_id,device_id,seq,hash) VALUES($1,$2,$3,$4)",
        &[&v, &d, &int(s.base.seq)?, &&s.base.hash[..]],
    )
    .await?;
    tx.execute(
        "INSERT INTO retained_checkpoints(vault_id,proof) VALUES($1,$2)
        ON CONFLICT(vault_id) DO UPDATE SET proof=excluded.proof",
        &[&v, &s.proof],
    )
    .await?;
    tx.execute(
        "UPDATE devices SET head_seq=$3,head_hash=$4 WHERE vault_id=$1 AND device_id=$2",
        &[&v, &d, &int(s.base.seq)?, &&s.base.hash[..]],
    )
    .await?;
    tx.execute(
        "UPDATE vaults SET vault_seq=$2,bytes=$3 WHERE id=$1",
        &[&v, &int(sequence)?, &int(cost)?],
    )
    .await?;
    Ok(true)
}
