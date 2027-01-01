use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::{Cursor, frame_cursor, server::Head};
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};

use super::{Sqlite, device_row, frame_at};
use crate::store::Prune;

pub(super) fn base(
    c: &Connection,
    vault: VaultId,
    device: DeviceId,
) -> rusqlite::Result<Option<Head>> {
    c.query_row(
        "SELECT seq,hash FROM log_bases WHERE vault_id=?1 AND device_id=?2",
        params![vault.as_bytes(), device.as_bytes()],
        |r| {
            Ok(Head {
                seq: r.get(0)?,
                hash: r.get(1)?,
            })
        },
    )
    .optional()
}

fn inventory(c: &Connection, vault: VaultId) -> rusqlite::Result<Vec<(DeviceId, Vec<u8>)>> {
    let mut stmt =
        c.prepare("SELECT device_id,cert FROM devices WHERE vault_id=?1 ORDER BY device_id")?;
    stmt.query_map([vault.as_bytes()], |r| {
        Ok((DeviceId::from_bytes(r.get(0)?), r.get(1)?))
    })?
    .collect()
}

impl Sqlite {
    pub(in crate::store) async fn retained_checkpoint(
        &self,
        vault: VaultId,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        self.read(move |c| {
            c.query_row(
                "SELECT proof FROM retained_checkpoints WHERE vault_id=?1",
                [vault.as_bytes()],
                |r| r.get(0),
            )
            .optional()
        })
        .await
    }
    pub(in crate::store) async fn enrolled(
        &self,
        vault: VaultId,
    ) -> anyhow::Result<Vec<(DeviceId, Vec<u8>)>> {
        self.read(move |c| inventory(c, vault)).await
    }

    pub(in crate::store) async fn prune(&self, request: Prune) -> anyhow::Result<bool> {
        self.run(move |c| {
            let tx = c.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if !prune_in(&tx, &request)? {
                return Ok(false);
            }
            tx.commit()?;
            Ok(true)
        })
        .await
    }
}

fn prune_in(tx: &Connection, p: &Prune) -> rusqlite::Result<bool> {
    let version: Option<u64> = tx
        .query_row(
            "SELECT join_version FROM vaults WHERE id=?1",
            [p.vault.as_bytes()],
            |r| r.get(0),
        )
        .optional()?;
    if version != Some(p.join_version)
        || inventory(tx, p.vault)? != p.enrolled
        || device_row(tx, p.vault, p.device)?.is_none_or(|row| row.head != p.expected)
        || p.cut.seq < 2
        || p.cut.seq > p.expected.seq
        || base(tx, p.vault, p.device)?.is_some_and(|base| base.seq >= p.cut.seq)
    {
        return Ok(false);
    }
    let raw = frame_at(tx, p.vault, p.device, p.cut.seq)?;
    if raw
        .as_ref()
        .and_then(|raw| frame_cursor(raw, p.cut.seq).ok())
        != Some(Cursor::from(p.cut))
    {
        return Ok(false);
    }
    let (v, d, cut) = (p.vault.as_bytes(), p.device.as_bytes(), p.cut.seq);
    let mut stmt = tx.prepare("SELECT device_id,seq,hash FROM log_bases WHERE vault_id=?1")?;
    for row in stmt.query_map([v], |r| {
        Ok((
            DeviceId::from_bytes(r.get(0)?),
            Head {
                seq: r.get(1)?,
                hash: r.get(2)?,
            },
        ))
    })? {
        let (device, existing) = row?;
        if !p.covers(&device, existing) {
            return Ok(false);
        }
    }
    let removed: u64 = tx.query_row(
        "SELECT COALESCE(SUM(length(frame)),0) FROM frames WHERE vault_id=?1 AND device_id=?2 AND seq BETWEEN 2 AND ?3",
        params![v,d,cut], |r| r.get(0),
    )?;
    let old: u64 = tx
        .query_row(
            "SELECT length(proof) FROM retained_checkpoints WHERE vault_id=?1",
            [v],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    let new = p.proof.len() as u64;
    if removed.saturating_add(old) <= new {
        return Ok(false);
    }
    tx.execute(
        "INSERT INTO retained_checkpoints(vault_id,proof) VALUES(?1,?2)
        ON CONFLICT(vault_id) DO UPDATE SET proof=excluded.proof",
        params![v, &p.proof],
    )?;
    tx.execute(
        "INSERT INTO log_bases(vault_id,device_id,seq,hash) VALUES(?1,?2,?3,?4)
         ON CONFLICT(vault_id,device_id) DO UPDATE SET seq=excluded.seq,hash=excluded.hash",
        params![v, d, cut, p.cut.hash],
    )?;
    tx.execute(
        "DELETE FROM frames WHERE vault_id=?1 AND device_id=?2 AND seq BETWEEN 2 AND ?3",
        params![v, d, cut],
    )?;
    tx.execute(
        "UPDATE vaults SET bytes=bytes-?2-?3+?4 WHERE id=?1",
        params![v, removed, old, new],
    )?;
    Ok(true)
}
