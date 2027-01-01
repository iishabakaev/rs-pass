use rs_pass_model::DeviceId;
use rs_pass_sync_proto::server::Head;
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};

use super::{Sqlite, device_row, register_device_in, retention::base, storage_default};
use crate::store::{RegisterDevice, SeedLog};

impl Sqlite {
    pub(in crate::store) async fn seed_log(&self, seed: SeedLog) -> anyhow::Result<bool> {
        self.run(move |c| {
            let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if !seed_in(&tx, &seed)? {
                return Ok(false);
            }
            tx.commit()?;
            Ok(true)
        })
        .await
    }
}

fn seed_in(tx: &Connection, s: &SeedLog) -> rusqlite::Result<bool> {
    let (v, d) = (s.vault.as_bytes(), s.device.as_bytes());
    let Some((version, mut vault_seq, used, join, quota)) = tx.query_row(
        "SELECT join_version,vault_seq,bytes,length(join_cbor),quota_bytes FROM vaults WHERE id=?1",
        [v], |r| Ok((r.get::<_, u64>(0)?,r.get::<_, u64>(1)?,r.get::<_, u64>(2)?,r.get::<_, u64>(3)?,r.get::<_, Option<u64>>(4)?))
    ).optional()? else { return Ok(false); };
    if version != s.join_version {
        return Ok(false);
    }
    if let Some(old) = base(tx, s.vault, s.device)? {
        return Ok(old == s.base);
    }
    if register_device_in(tx, s.vault, s.device, &s.cert, s.device_limit)? == RegisterDevice::Limit
    {
        return Ok(false);
    }
    let Some(row) = device_row(tx, s.vault, s.device)? else {
        return Ok(false);
    };
    if row.cert != s.cert || (row.head.seq != 0 && row.head != s.first_cursor) {
        return Ok(false);
    }
    let mut bases = tx.prepare("SELECT device_id,seq,hash FROM log_bases WHERE vault_id=?1")?;
    for row in bases.query_map([v], |r| {
        Ok((
            DeviceId::from_bytes(r.get(0)?),
            Head {
                seq: r.get(1)?,
                hash: r.get(2)?,
            },
        ))
    })? {
        let (id, base) = row?;
        if !s.covers(&id, base) {
            return Ok(false);
        }
    }
    let old: u64 = tx
        .query_row(
            "SELECT length(proof) FROM retained_checkpoints WHERE vault_id=?1",
            [v],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    let cost = used
        .saturating_sub(old)
        .saturating_add(s.proof.len() as u64)
        .saturating_add(if row.head.seq == 0 {
            s.first.len() as u64
        } else {
            0
        });
    if cost.saturating_add(join) > storage_default::effective_quota(tx, quota, s.quota)? {
        return Ok(false);
    }
    if row.head.seq == 0 {
        vault_seq += 1;
        tx.execute("INSERT INTO frames(vault_id,device_id,seq,vault_seq,frame,item_id) VALUES(?1,?2,1,?3,?4,X'')",
            params![v,d,vault_seq,&s.first])?;
    }
    tx.execute(
        "INSERT INTO log_bases(vault_id,device_id,seq,hash) VALUES(?1,?2,?3,?4)",
        params![v, d, s.base.seq, s.base.hash],
    )?;
    tx.execute(
        "INSERT INTO retained_checkpoints(vault_id,proof) VALUES(?1,?2)
        ON CONFLICT(vault_id) DO UPDATE SET proof=excluded.proof",
        params![v, &s.proof],
    )?;
    tx.execute(
        "UPDATE devices SET head_seq=?3,head_hash=?4 WHERE vault_id=?1 AND device_id=?2",
        params![v, d, s.base.seq, s.base.hash],
    )?;
    tx.execute(
        "UPDATE vaults SET vault_seq=?2,bytes=?3 WHERE id=?1",
        params![v, vault_seq, cost],
    )?;
    Ok(true)
}
