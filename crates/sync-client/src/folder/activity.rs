use std::fs::{self, File};
use std::io::{ErrorKind, Write as _};
#[cfg(any(target_os = "android", test))]
use std::io::{Read as _, Seek as _, SeekFrom};

use rs_pass_model::DeviceId;
use rs_pass_sync_proto::{
    Error as ProtoError,
    activity::{ActivityPacket, MAX_ACTIVITY_PACKET},
    membership::Roster,
};

use super::{FolderTransport, sync_dir};
#[cfg(any(target_os = "android", test))]
use crate::document_tree as tree;
use crate::{Result, io};

impl FolderTransport {
    pub(super) fn activity_read(&self, device: DeviceId) -> Result<Option<Vec<u8>>> {
        let path = self.devices_dir().join(format!("{device}.activity"));
        let limit = MAX_ACTIVITY_PACKET as u64 + 1;
        #[cfg(any(target_os = "android", test))]
        let document = tree::is_document_tree(&path).then(|| {
            tree::with(&path, |host, path| {
                let mut bytes = Vec::new();
                host.open_read(path)?.take(limit).read_to_end(&mut bytes)?;
                Ok(bytes)
            })
        });
        #[cfg(not(any(target_os = "android", test)))]
        let document: Option<std::io::Result<Vec<u8>>> = None;
        let read = match document {
            Some(read) => read,
            None => self
                .access
                .read_limited(&path, Some(limit))
                .map_err(io("coordinate activity packet"))?,
        };
        match read {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io("read activity packet")(e)),
        }
    }

    pub(super) fn activity_publish(
        &self,
        device: DeviceId,
        roster: &Roster,
        bytes: &[u8],
    ) -> Result<i64> {
        let packet = ActivityPacket::decode(bytes)?;
        packet.verify(self.vault_id, roster)?;
        if packet.cert().device_id != device {
            return Err(ProtoError::Signature.into());
        }
        #[cfg(any(target_os = "android", test))]
        if tree::is_document_tree(&self.root) {
            return self.activity_publish_tree(device, roster, bytes, &packet);
        }
        let _lock = self.lock_folder_publication()?;
        self.check_activity_policy(&packet, roster)?;
        if let Some(old) = self.activity_read(device)?
            && let Some(version) = existing_version(&old, &packet, roster)?
        {
            return Ok(version);
        }
        let path = self.devices_dir().join(format!("{device}.activity"));
        self.access
            .write(&path, true, |path| {
                let tmp = self.devices_dir().join(format!(".{device}.activity.tmp"));
                let mut file = File::create(&tmp).map_err(io("stage activity packet"))?;
                file.write_all(bytes)
                    .and_then(|()| file.sync_all())
                    .map_err(io("write activity packet"))?;
                fs::rename(tmp, path).map_err(io("publish activity packet"))?;
                sync_dir(&self.devices_dir())?;
                Ok(packet.version())
            })
            .map_err(io("coordinate activity packet"))?
    }

    fn check_activity_policy(&self, packet: &ActivityPacket, known: &Roster) -> Result<()> {
        use rs_pass_sync_proto::membership::Membership;
        let anchor = known.anchor.ok_or(ProtoError::Signature)?;
        let join = self.read_join()?.ok_or(ProtoError::Signature)?;
        if join
            .revocations
            .iter()
            .any(|entry| entry.device_id == packet.cert().device_id)
        {
            return Err(ProtoError::Signature.into());
        }
        let current = Membership::from_entries(join.entries)?.fold(self.vault_id, &anchor);
        packet.verify(self.vault_id, &current)?;
        Ok(())
    }

    #[cfg(any(target_os = "android", test))]
    fn activity_publish_tree(
        &self,
        device: DeviceId,
        roster: &Roster,
        bytes: &[u8],
        packet: &ActivityPacket,
    ) -> Result<i64> {
        let _lock = self.lock_tree()?;
        self.check_activity_policy(packet, roster)?;
        let path = self.devices_dir().join(format!("{device}.activity"));
        let mut file = tree::with(&path, |host, path| host.open_log(path))
            .map_err(io("open activity packet"))?;
        let mut old = Vec::new();
        (&mut file)
            .take(MAX_ACTIVITY_PACKET as u64 + 1)
            .read_to_end(&mut old)
            .map_err(io("read activity packet"))?;
        if let Some(version) = existing_version(&old, packet, roster)? {
            return Ok(version);
        }
        file.seek(SeekFrom::Start(0))
            .and_then(|_| file.write_all(bytes))
            .and_then(|()| file.set_len(bytes.len() as u64))
            .and_then(|()| file.sync_all())
            .map_err(io("write activity packet"))?;
        Ok(packet.version())
    }
}

fn existing_version(
    bytes: &[u8],
    candidate: &ActivityPacket,
    roster: &Roster,
) -> Result<Option<i64>> {
    let Ok(existing) = ActivityPacket::decode(bytes) else {
        return Ok(None);
    };
    if existing.vault() != candidate.vault()
        || existing.cert().device_id != candidate.cert().device_id
        || existing.cert().device_key != candidate.cert().device_key
        || ActivityPacket::actor(existing.cert(), roster).is_err()
    {
        return Ok(None);
    }
    if existing.version() == candidate.version() && existing.signature() != candidate.signature() {
        return Err(ProtoError::Fork.into());
    }
    Ok((existing.version() >= candidate.version()).then_some(existing.version()))
}
