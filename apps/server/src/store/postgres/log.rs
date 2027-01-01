//! Device logs: heads, chunked reads, compare-and-append.

use anyhow::Context as _;
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::server::{DeviceHead, Heads};

use super::{PAGE, Postgres, bytes, device_row, head, int, storage_default, uint};
use crate::store::{Append, Appended, Chunk, ChunkFill};

mod retention;
mod seed;

impl Postgres {
    pub(in crate::store) async fn heads(&self, vault: VaultId) -> anyhow::Result<Heads> {
        let v = &vault.as_bytes()[..];
        let client = self.client().await?;
        let rows = client.query(crate::store::HEADS_SQL, &[&v]).await?;
        let mut devices = Vec::with_capacity(rows.len());
        let mut vault_seq = 0;
        for row in &rows {
            vault_seq = uint(row, 0)?;
            if let Some(id) = row.try_get::<_, Option<&[u8]>>(1)? {
                devices.push(DeviceHead {
                    device_id: DeviceId::from_bytes(
                        id.try_into().context("invalid device id length")?,
                    ),
                    head: head(row, 2)?,
                });
            }
        }
        Ok(Heads { devices, vault_seq })
    }

    pub(in crate::store) async fn first_frame(
        &self,
        vault: VaultId,
        device: DeviceId,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        frame_at(&**self.client().await?, vault, device, 1).await
    }

    pub(in crate::store) async fn read_chunk(
        &self,
        vault: VaultId,
        device: DeviceId,
        after: u64,
        max: usize,
    ) -> anyhow::Result<Option<Chunk>> {
        let mut client = self.client().await?;
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await?;
        let Some(row) = device_row(&*tx, vault, device).await? else {
            return Ok(None);
        };
        let base = retention::base(&*tx, vault, device).await?;
        let first = if after > 0 || base.is_some() {
            frame_at(&*tx, vault, device, 1).await?.unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut fill = ChunkFill::new(max);
        let (v, d) = (&vault.as_bytes()[..], &device.as_bytes()[..]);
        let mut cursor = int(base.map_or(after, |base| after.max(base.seq)))?;
        'pages: loop {
            let rows = tx
                .query(
                    "SELECT seq, frame, item_id FROM frames WHERE vault_id = $1
                     AND device_id = $2 AND seq > $3 ORDER BY seq LIMIT $4",
                    &[&v, &d, &cursor, &PAGE],
                )
                .await?;
            for r in &rows {
                cursor = r.try_get(0)?;
                let (frame, item) = (r.try_get::<_, &[u8]>(1)?, r.try_get(2)?);
                if !fill.take(cursor.cast_unsigned(), frame, item) {
                    break 'pages;
                }
            }
            if rows.len() < usize::try_from(PAGE).unwrap_or(usize::MAX) {
                break;
            }
        }
        tx.commit().await?;
        Ok(Some(fill.chunk(row.head, first, base)))
    }

    pub(in crate::store) async fn append(&self, a: Append) -> anyhow::Result<Appended> {
        let mut client = self.client().await?;
        let tx = client.transaction().await?;
        let outcome = append_in(&tx, &a).await?;
        if outcome == Appended::Done {
            tx.commit().await?;
        }
        Ok(outcome)
    }
}

async fn frame_at(
    c: &impl tokio_postgres::GenericClient,
    vault: VaultId,
    device: DeviceId,
    seq: u64,
) -> anyhow::Result<Option<Vec<u8>>> {
    let row = c
        .query_opt(
            "SELECT frame FROM frames WHERE vault_id = $1 AND device_id = $2 AND seq = $3",
            &[&&vault.as_bytes()[..], &&device.as_bytes()[..], &int(seq)?],
        )
        .await?;
    Ok(row.map(|r| r.try_get(0)).transpose()?)
}

async fn append_in(tx: &tokio_postgres::Transaction<'_>, a: &Append) -> anyhow::Result<Appended> {
    let (v, d) = (&a.vault.as_bytes()[..], &a.device.as_bytes()[..]);
    let vault = tx
        .query_one(
            "SELECT join_version, vault_seq, bytes, octet_length(join_cbor)::BIGINT, quota_bytes FROM vaults
             WHERE id = $1 FOR UPDATE",
            &[&v],
        )
        .await?;
    let (join_version, vault_seq, used) = (uint(&vault, 0)?, uint(&vault, 1)?, uint(&vault, 2)?);
    let join_len = uint(&vault, 3)?;
    if join_version != a.join_version {
        return Ok(Appended::JoinChanged);
    }
    if let Some(mirror) = &a.mirror {
        // Serialize an operator block of either device with this append.
        let rows = tx.query(
            "SELECT server_blocked FROM devices WHERE vault_id=$1 AND device_id IN ($2,$3) ORDER BY device_id FOR UPDATE",
            &[&v, &d, &mirror.sender.as_bytes().as_slice()],
        ).await?;
        for row in rows {
            if row.try_get::<_, bool>(0)? {
                return Ok(Appended::Forbidden);
            }
        }
        let registered = super::register_device_in(
            tx,
            a.vault,
            a.device,
            &mirror.certificate,
            mirror.device_limit,
        )
        .await?;
        if let Some(failure) = mirror.registration_failure(registered) {
            return Ok(failure);
        }
    }
    let head = device_row(tx, a.vault, a.device)
        .await?
        .context("device row missing")?
        .head;
    if head != a.expected {
        return Ok(Appended::Diverged(head));
    }
    let added: u64 = a.frames.iter().map(|f| f.bytes.len() as u64).sum();
    let stored_quota = vault
        .try_get::<_, Option<i64>>(4)?
        .map(u64::try_from)
        .transpose()?;
    let quota = storage_default::effective_quota(tx, stored_quota, a.quota).await?;
    if used.saturating_add(join_len).saturating_add(added) > quota {
        return Ok(Appended::Quota);
    }
    let insert = tx
        .prepare(
            "INSERT INTO frames (vault_id, device_id, seq, vault_seq, frame, item_id)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .await?;
    for (i, frame) in (1u64..).zip(&a.frames) {
        let (seq, vseq) = (int(a.expected.seq + i)?, int(vault_seq + i)?);
        let item = frame.item_column();
        tx.execute(&insert, &[&v, &d, &seq, &vseq, &frame.bytes, &item])
            .await?;
    }
    let count = a.frames.len() as u64;
    tx.execute(
        "UPDATE vaults SET vault_seq = $2, bytes = $3 WHERE id = $1",
        &[&v, &int(vault_seq + count)?, &int(used + added)?],
    )
    .await?;
    tx.execute(
        "UPDATE devices SET head_seq = $3, head_hash = $4 WHERE vault_id = $1 AND device_id = $2",
        &[&v, &d, &int(a.head.seq)?, &&a.head.hash[..]],
    )
    .await?;
    Ok(Appended::Done)
}
