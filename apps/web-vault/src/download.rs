use std::collections::BTreeMap;

use rs_pass_model::{DeviceId, Record};
use rs_pass_sync_proto::membership::Op;
use rs_pass_sync_proto::sealed_record::{open_index, open_state};
use rs_pass_sync_proto::server::{Heads, LogChunk};
use rs_pass_sync_proto::{
    Checkpoint, CheckpointRef, Cursor, DeviceCert, Entry, Payload, RetainedProof, Stamp, Verified,
    continue_log, merge, split_frames,
};
use wasm_bindgen::prelude::*;

use crate::{WebVault, invalid};

#[derive(Default)]
pub(super) struct Download {
    logs: BTreeMap<DeviceId, Log>,
}

#[derive(Clone)]
struct Log {
    head: Cursor,
    cursor: Cursor,
    left_at: Option<u64>,
    cert: Option<DeviceCert>,
}

impl Download {
    pub(super) fn complete(&self) -> bool {
        self.logs.values().all(|log| log.cursor == log.head)
    }
}

#[wasm_bindgen]
impl WebVault {
    /// Capture the log heads to check before showing any value.
    ///
    /// # Errors
    /// The server sent malformed or repeated device heads.
    pub fn heads(&mut self, bytes: &[u8]) -> Result<String, JsError> {
        let heads: Heads = minicbor::decode(bytes).map_err(|_| invalid())?;
        for item in heads.devices {
            if self
                .download
                .logs
                .insert(
                    item.device_id,
                    Log {
                        head: item.head.into(),
                        cursor: Cursor::START,
                        left_at: None,
                        cert: None,
                    },
                )
                .is_some()
            {
                return Err(invalid());
            }
        }
        serde_json::to_string(
            &self
                .download
                .logs
                .iter()
                .filter(|(_, log)| log.head.seq != 0)
                .map(|(device, _)| device.to_string())
                .collect::<Vec<_>>(),
        )
        .map_err(|_| invalid())
    }

    /// Return the advertised checkpoint locator, if any.
    ///
    /// # Errors
    /// A locator could not be encoded.
    pub fn checkpoint_locator(&self) -> Result<String, JsError> {
        let locator = self.join.checkpoint.map(|reference| {
            (
                reference.writer.to_string(),
                reference.before.seq.to_string(),
            )
        });
        serde_json::to_string(&locator).map_err(|_| invalid())
    }

    /// Seed the shared item state with a verified checkpoint, if available.
    ///
    /// # Errors
    /// An authenticated checkpoint could not be installed.
    pub fn checkpoint(&mut self, bytes: &[u8]) -> Result<bool, JsError> {
        let Some(reference) = self.join.checkpoint else {
            return Ok(false);
        };
        let checkpoint = (|| {
            let chunk: LogChunk = minicbor::decode(bytes).ok()?;
            let first = *split_frames(&chunk.frames).ok()?.first()?;
            let read = continue_log(
                &chunk.first,
                first,
                self.authority(),
                self.id,
                reference.writer,
                &reference.before,
            )
            .ok()?;
            if read.cursor != reference.frame {
                return None;
            }
            let snapshot = read
                .frames
                .into_iter()
                .next()?
                .into_checkpoint(
                    self.authority(),
                    self.roster.as_ref(),
                    &self.join,
                    &read.cert?,
                )
                .ok()?;
            (snapshot.created == reference.created).then_some(snapshot)
        })();
        let Some(checkpoint) = checkpoint else {
            return Ok(false);
        };
        self.install(reference, &checkpoint)?;
        Ok(true)
    }

    /// Verify archival proof when a log prefix is no longer on the server.
    ///
    /// # Errors
    /// Invalid checkpoint authority, coverage, signatures or signed acknowledgments.
    pub fn retained_checkpoint(&mut self, bytes: &[u8]) -> Result<(), JsError> {
        let proof = RetainedProof::from_cbor(bytes).map_err(|_| invalid())?;
        let (reference, checkpoint, _) = proof
            .verify(self.id, &self.join, self.roster.as_ref())
            .map_err(|_| invalid())?;
        self.install(reference, &checkpoint)
    }

    /// Cursor for the next read. `None` indicates that the captured head was verified.
    ///
    /// # Errors
    /// Unknown device.
    pub fn after(&self, id: &str) -> Result<Option<u64>, JsError> {
        let id = id.parse().map_err(|_| invalid())?;
        let log = self.download.logs.get(&id).ok_or_else(invalid)?;
        Ok((log.cursor != log.head).then_some(log.cursor.seq))
    }

    /// Verify the next page of the log and merge the accepted records locally.
    ///
    /// # Errors
    /// Missing, malformed, forked or unauthenticated frames.
    pub fn apply_chunk(&mut self, id: &str, bytes: &[u8]) -> Result<(), JsError> {
        let device: DeviceId = id.parse().map_err(|_| invalid())?;
        let mut log = self
            .download
            .logs
            .get(&device)
            .cloned()
            .ok_or_else(invalid)?;
        let chunk: LogChunk = minicbor::decode(bytes).map_err(|_| invalid())?;
        if chunk.base.is_some_and(|base| base.seq > log.cursor.seq) || chunk.head.seq < log.head.seq
        {
            return Err(invalid());
        }
        let count = usize::try_from(log.head.seq - log.cursor.seq).map_err(|_| invalid())?;
        let mut length = 0;
        for frame in split_frames(&chunk.frames)
            .map_err(|_| invalid())?
            .into_iter()
            .take(count)
        {
            length += frame.len();
        }
        let frames = chunk.frames.get(..length).ok_or_else(invalid)?;
        let read = continue_log(
            &chunk.first,
            frames,
            self.authority(),
            self.id,
            device,
            &log.cursor,
        )
        .map_err(|_| invalid())?;
        if read.cursor.seq <= log.cursor.seq
            || (read.cursor.seq == log.head.seq && read.cursor != log.head)
        {
            return Err(invalid());
        }
        let cert = read.cert.ok_or_else(invalid)?;
        let revoked = self
            .join
            .revocations
            .iter()
            .filter(|r| r.device_id == device)
            .map(|r| r.accepted_until)
            .min();
        if log.cert.as_ref().is_some_and(|known| known != &cert) {
            return Err(invalid());
        }
        let member = self
            .roster
            .as_ref()
            .and_then(|r| r.cert_member(&cert))
            .map(|m| (m.key.user_id, *m.key.public.signing()));
        for frame in read.frames {
            let seq = frame.seq;
            if revoked.is_some_and(|limit| seq > limit)
                || log.left_at.is_some_and(|limit| seq > limit)
            {
                continue;
            }
            if let Payload::Membership(entry) = &frame.payload
                && let Op::Remove { user_id, .. } = &entry.op
                && *user_id == entry.signer
                && member.is_some_and(|(id, key)| id == *user_id && entry.verify(&key).is_ok())
            {
                log.left_at = Some(seq);
            }
            if self
                .roster
                .as_ref()
                .is_none_or(|r| r.may_write_at(&cert, seq))
                && let Some(record) = frame.into_record()
            {
                self.apply(&record.record)?;
            }
        }
        log.cursor = read.cursor;
        log.cert = Some(cert);
        self.download.logs.insert(device, log);
        Ok(())
    }
}

impl WebVault {
    fn install(
        &mut self,
        reference: CheckpointRef,
        checkpoint: &Verified<Checkpoint>,
    ) -> Result<(), JsError> {
        for head in &checkpoint.heads {
            let device = head.cert.device_id;
            let cursor = if device == reference.writer {
                reference.frame
            } else {
                head.cursor
            };
            let log = self.download.logs.get_mut(&device).ok_or_else(invalid)?;
            if cursor.seq > log.head.seq || (cursor.seq == log.head.seq && cursor != log.head) {
                return Err(invalid());
            }
            log.cursor = cursor;
            log.left_at = head.left_at;
            log.cert = Some(head.cert.clone());
        }
        for record in checkpoint.records() {
            self.apply(&record.record)?;
        }
        Ok(())
    }

    fn apply(&mut self, record: &Record) -> Result<(), JsError> {
        if self
            .items
            .get(&record.id)
            .is_some_and(|item| matches!(item, Entry::Tombstone { .. }))
        {
            return Ok(());
        }
        let remote = if record.deleted {
            Entry::Tombstone {
                id: record.id,
                stamp: Stamp {
                    hlc: record.hlc,
                    device: record.device,
                },
            }
        } else {
            let keys = self.keys.iter().map(|(vault, index)| (vault, index));
            let index = open_index(record, keys.clone()).map_err(|_| invalid())?;
            Entry::Live(Box::new(
                open_state(record, &index, keys.map(|(vault, _)| vault)).map_err(|_| invalid())?,
            ))
        };
        let item = match self.items.remove(&record.id) {
            Some(local) => merge(&local, &remote).map_err(|_| invalid())?.entry,
            None => remote,
        };
        self.items.insert(record.id, item);
        Ok(())
    }
}
