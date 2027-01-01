//! Folder transport against a real directory.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use rs_pass_crypto::{KdfParams, Salt, SigningKey, UserKeyset, VerifyingKey};
use rs_pass_model::{DeviceId, Hlc, ItemId, Record, Timestamp, VaultId};
use rs_pass_sync_client::{Error, FolderTransport, FolderWatch, Result, Transport};
use rs_pass_sync_proto::{
    CheckpointRef, Cursor, DeviceCert, DeviceLabel, JoinInfo, Payload, RetainedProof, SignedRecord,
    append_frame,
};

struct Device {
    id: DeviceId,
    key: SigningKey,
    cursor: Cursor,
}

struct Fixture {
    dir: tempfile::TempDir,
    vault: VaultId,
    user: SigningKey,
}

impl Fixture {
    fn new() -> Result<Self> {
        let dir = tempfile::tempdir().map_err(|source| Error::Io {
            op: "tempdir",
            source,
        })?;
        Ok(Self {
            dir,
            vault: VaultId::new_random(),
            user: SigningKey::generate().map_err(proto)?,
        })
    }

    fn user_key(&self) -> VerifyingKey {
        self.user.verifying_key()
    }

    fn transport(&self) -> Result<FolderTransport> {
        FolderTransport::open(self.dir.path(), self.vault)
    }

    /// New device whose log holds its certificate.
    fn device(&self) -> Result<Device> {
        let mut device = Device {
            id: DeviceId::new_random(),
            key: SigningKey::generate().map_err(proto)?,
            cursor: Cursor::START,
        };
        let cert = DeviceCert::issue(
            &self.user,
            device.id,
            &device.key.verifying_key(),
            Timestamp(0),
            DeviceLabel::this_platform(None),
        )?;
        self.push(&mut device, vec![Payload::DeviceCert(cert)])?;
        Ok(device)
    }

    fn records(&self, key: &SigningKey, device: DeviceId, n: u64) -> Result<Vec<Payload>> {
        (0..n)
            .map(|i| {
                let record = Record {
                    id: ItemId::new_random(),
                    vault_id: self.vault,
                    hlc: Hlc::new(i, 0),
                    device,
                    deleted: false,
                    item_key: vec![1],
                    index: vec![2],
                    secret: vec![3],
                };
                Ok(Payload::Record(SignedRecord::sign(key, record)?))
            })
            .collect()
    }

    fn frames(
        &self,
        device: &mut Device,
        payloads: Vec<Payload>,
    ) -> Result<(Vec<Vec<u8>>, Cursor)> {
        let start = device.cursor;
        let mut frames = Vec::new();
        for payload in payloads {
            let (bytes, next) =
                append_frame(&device.key, &device.cursor, self.vault, device.id, payload)?;
            frames.push(bytes);
            device.cursor = next;
        }
        Ok((frames, start))
    }

    fn push_records(&self, device: &mut Device, n: u64) -> Result<()> {
        let records = self.records(&device.key, device.id, n)?;
        self.push(device, records)
    }

    fn push(&self, device: &mut Device, payloads: Vec<Payload>) -> Result<()> {
        let (frames, start) = self.frames(device, payloads)?;
        self.transport()?
            .push(device.id, &self.user_key(), &start, &frames)
    }

    fn log(&self, device: &Device) -> std::path::PathBuf {
        self.dir
            .path()
            .join(self.vault.to_string())
            .join("devices")
            .join(format!("{}.log", device.id))
    }
}

fn proto(e: rs_pass_crypto::Error) -> Error {
    Error::Proto(e.into())
}

fn io(op: &'static str) -> impl FnOnce(std::io::Error) -> Error {
    move |source| Error::Io { op, source }
}

fn pull_one(
    fx: &Fixture,
    own: &Device,
    from: &Device,
    known: &BTreeMap<DeviceId, Cursor>,
) -> Result<rs_pass_sync_proto::LogRead> {
    let pulled = fx.transport()?.pull(own.id, &fx.user_key(), known)?;
    pulled
        .into_iter()
        .find(|p| p.device == from.id)
        .map_or(Err(Error::JoinExists), |p| p.read)
}

fn join_info() -> Result<JoinInfo> {
    let keyset = UserKeyset::generate().map_err(proto)?;
    Ok(JoinInfo {
        user_id: [1; 16],
        salt: Salt::generate().map_err(proto)?,
        kdf: KdfParams::V1,
        wrapped_keyset: vec![1, 2],
        user_public: keyset.public_key().map_err(proto)?,
        wrapped_vault_key: vec![3],
        wrapped_index_key: vec![4],
        revocations: Vec::new(),
        epoch: 1,
        retired: Vec::new(),
        entries: Vec::new(),
        signer: None,
        signature: None,
        checkpoint: None,
        checkpoint_acks: Vec::new(),
    })
}

#[test]
fn join_is_written_once() -> Result<()> {
    let fx = Fixture::new()?;
    let t = fx.transport()?;
    assert!(t.read_join()?.is_none());
    let join = join_info()?;
    t.write_join(&join)?;
    t.write_join(&join)?;
    assert_eq!(t.read_join()?.map(|j| j.wrapped_keyset), Some(vec![1, 2]));
    let other = JoinInfo {
        wrapped_keyset: vec![9],
        ..join
    };
    assert!(matches!(t.write_join(&other), Err(Error::JoinExists)));
    Ok(())
}

#[test]
fn pruning_checks_enrollment_again_before_publishing() -> Result<()> {
    let fx = Fixture::new()?;
    let t = fx.transport()?;
    let mut author = fx.device()?;
    fx.push_records(&mut author, 5)?;
    let mut join = join_info()?;
    let checkpoint = CheckpointRef {
        writer: author.id,
        before: author.cursor,
        frame: author.cursor,
        created: Timestamp(1),
    };
    join.checkpoint = Some(checkpoint);
    t.write_join(&join)?;
    let certificate = t
        .read(author.id, &fx.user_key(), None)?
        .cert
        .ok_or(Error::JoinExists)?;
    let proof = RetainedProof {
        join: join.to_cbor()?,
        first: Vec::new(),
        frame: Vec::new(),
        certificates: vec![certificate.to_cbor()?.into()],
    };
    let before = fs::read(fx.log(&author)).map_err(io("read original log"))?;
    // A device publishes its first frame after the caller collected the proof.
    fx.device()?;
    assert!(matches!(
        Transport::prune_own(
            &t,
            author.id,
            &fx.user_key(),
            checkpoint,
            author.cursor,
            author.cursor,
            &proof,
        ),
        Err(Error::RetentionChanged)
    ));
    assert_eq!(
        fs::read(fx.log(&author)).map_err(io("read preserved log"))?,
        before
    );
    assert!(t.retained_checkpoint()?.is_none());
    Ok(())
}

#[test]
fn two_devices_write_concurrently_and_see_each_other() -> Result<()> {
    let fx = Fixture::new()?;
    let (mut a, mut b) = (fx.device()?, fx.device()?);
    std::thread::scope(|s| -> Result<()> {
        let fx = &fx;
        let ja = s.spawn(|| (0..10).try_for_each(|_| fx.push_records(&mut a, 2)));
        let jb = s.spawn(|| (0..10).try_for_each(|_| fx.push_records(&mut b, 2)));
        ja.join().map_err(|_| Error::JoinExists)??;
        jb.join().map_err(|_| Error::JoinExists)??;
        Ok(())
    })?;
    let from_a = pull_one(&fx, &b, &a, &BTreeMap::new())?;
    let from_b = pull_one(&fx, &a, &b, &BTreeMap::new())?;
    assert_eq!((from_a.frames.len(), from_b.frames.len()), (21, 21));
    assert_eq!(from_a.cursor, a.cursor);
    Ok(())
}

#[test]
fn torn_tail_is_skipped_by_readers_and_dropped_by_writer() -> Result<()> {
    let fx = Fixture::new()?;
    let (mut a, b) = (fx.device()?, fx.device()?);
    fx.push_records(&mut a, 2)?;
    // Crash mid-append: half of the next frame reaches the disk.
    let mut ghost = Device {
        id: a.id,
        key: SigningKey::generate().map_err(proto)?,
        cursor: a.cursor,
    };
    let (frames, _) = fx.frames(&mut ghost, fx.records(&a.key, a.id, 1)?)?;
    let half = frames
        .first()
        .map(|f| &f[..f.len() / 2])
        .unwrap_or_default();
    OpenOptions::new()
        .append(true)
        .open(fx.log(&a))
        .and_then(|mut f| f.write_all(half))
        .map_err(io("tear"))?;

    let seen = pull_one(&fx, &b, &a, &BTreeMap::new())?;
    assert!(seen.incomplete_tail);
    assert_eq!(seen.frames.len(), 3);

    fx.push_records(&mut a, 1)?;
    let known = BTreeMap::from([(a.id, seen.cursor)]);
    let next = pull_one(&fx, &b, &a, &known)?;
    assert!(!next.incomplete_tail);
    assert_eq!(next.frames.len(), 1);
    Ok(())
}

#[test]
fn tampered_frame_is_rejected() -> Result<()> {
    let fx = Fixture::new()?;
    let (mut a, b) = (fx.device()?, fx.device()?);
    fx.push_records(&mut a, 2)?;
    let path = fx.log(&a);
    let mut bytes = fs::read(&path).map_err(io("read"))?;
    let at = bytes.len() - 70;
    if let Some(byte) = bytes.get_mut(at) {
        *byte ^= 1;
    }
    fs::write(&path, bytes).map_err(io("write"))?;
    assert!(pull_one(&fx, &b, &a, &BTreeMap::new()).is_err());
    Ok(())
}

#[test]
fn replayed_older_log_is_rollback() -> Result<()> {
    let fx = Fixture::new()?;
    let (mut a, b) = (fx.device()?, fx.device()?);
    fx.push_records(&mut a, 1)?;
    let old = fs::read(fx.log(&a)).map_err(io("read"))?;
    fx.push_records(&mut a, 2)?;
    let seen = pull_one(&fx, &b, &a, &BTreeMap::new())?;
    fs::write(fx.log(&a), old).map_err(io("replay"))?;
    let known = BTreeMap::from([(a.id, seen.cursor)]);
    let err = pull_one(&fx, &b, &a, &known).err();
    assert!(matches!(
        err,
        Some(Error::Proto(rs_pass_sync_proto::Error::Rollback))
    ));
    let mut short = fs::read(fx.log(&a)).map_err(io("read"))?;
    short.push(8); // first length byte of an unfinished frame
    fs::write(fx.log(&a), &short).map_err(io("write torn tail"))?;
    assert!(matches!(
        fx.push_records(&mut a, 1),
        Err(Error::Proto(rs_pass_sync_proto::Error::Rollback))
    ));
    assert_eq!(fs::read(fx.log(&a)).map_err(io("read"))?, short);
    Ok(())
}

#[test]
fn stale_writer_cursor_is_diverged() -> Result<()> {
    let fx = Fixture::new()?;
    let mut a = fx.device()?;
    let mut stale = Device {
        id: a.id,
        key: SigningKey::generate().map_err(proto)?,
        cursor: a.cursor,
    };
    fx.push_records(&mut a, 1)?;
    let (frames, start) = fx.frames(&mut stale, fx.records(&a.key, a.id, 1)?)?;
    let err = fx
        .transport()?
        .push(a.id, &fx.user_key(), &start, &frames)
        .err();
    assert!(matches!(
        err,
        Some(Error::Diverged {
            on_disk: 2,
            expected: 1
        })
    ));
    Ok(())
}

#[test]
fn torn_header_is_rewritten() -> Result<()> {
    let fx = Fixture::new()?;
    let id = DeviceId::new_random();
    let devices = fx.dir.path().join(fx.vault.to_string()).join("devices");
    fx.transport()?;
    fs::write(devices.join(format!("{id}.log")), b"RS").map_err(io("write"))?;
    let mut device = Device {
        id,
        key: SigningKey::generate().map_err(proto)?,
        cursor: Cursor::START,
    };
    let cert = DeviceCert::issue(
        &fx.user,
        id,
        &device.key.verifying_key(),
        Timestamp(0),
        DeviceLabel::this_platform(None),
    )?;
    fx.push(&mut device, vec![Payload::DeviceCert(cert)])?;
    let reader = fx.device()?;
    assert_eq!(
        pull_one(&fx, &reader, &device, &BTreeMap::new())?
            .frames
            .len(),
        1
    );
    Ok(())
}

#[test]
fn foreign_files_are_ignored() -> Result<()> {
    let fx = Fixture::new()?;
    let a = fx.device()?;
    let devices = fx.dir.path().join(fx.vault.to_string()).join("devices");
    for name in [
        format!("{} (conflicted copy).log", a.id),
        ".tmp".into(),
        "notes.txt".into(),
    ] {
        fs::write(devices.join(name), b"x").map_err(io("write"))?;
    }
    assert_eq!(fx.transport()?.devices()?, vec![a.id]);
    Ok(())
}

#[test]
fn icloud_placeholder_counts_as_its_device_once() -> Result<()> {
    let fx = Fixture::new()?;
    let a = fx.device()?;
    let evicted = DeviceId::new_random();
    let devices = fx.dir.path().join(fx.vault.to_string()).join("devices");
    for name in [
        format!(".{evicted}.log.icloud"),
        format!(".{}.log.icloud", a.id),
    ] {
        fs::write(devices.join(name), b"x").map_err(io("write"))?;
    }
    let mut expected = vec![a.id, evicted];
    expected.sort();
    assert_eq!(fx.transport()?.devices()?, expected);
    Ok(())
}

#[test]
fn watcher_reports_changed_device() -> Result<()> {
    let fx = Fixture::new()?;
    let t = fx.transport()?;
    let (tx, rx) = mpsc::channel();
    let _watch = FolderWatch::start(&t, move |device| {
        let _ = tx.send(device);
    })?;
    std::thread::sleep(Duration::from_millis(200));
    let a = fx.device()?;
    let changed = rx.recv_timeout(Duration::from_secs(10)).ok();
    assert_eq!(changed, Some(a.id));
    assert!(Path::new(&fx.log(&a)).exists());
    Ok(())
}

#[test]
fn pruning_and_concurrent_append_keep_the_same_signed_chain() -> Result<()> {
    let fx = Fixture::new()?;
    let mut device = fx.device()?;
    fx.push_records(&mut device, 6)?;
    let cut = device.cursor;
    fx.push_records(&mut device, 2)?;
    let (frames, expected) = {
        let records = fx.records(&device.key, device.id, 1)?;
        fx.frames(&mut device, records)?
    };
    let ready = std::sync::Barrier::new(2);
    let transport = fx.transport()?;
    let auth = fx.user_key();
    let id = device.id;
    let (pruned, pushed) = std::thread::scope(|scope| {
        let prune = scope.spawn(|| {
            ready.wait();
            transport.prune_own(id, &auth, cut, expected)
        });
        let push = scope.spawn(|| {
            ready.wait();
            transport.push(id, &auth, &expected, &frames)
        });
        (prune.join().expect("pruner"), push.join().expect("writer"))
    });
    pushed?;
    assert!(matches!(
        pruned,
        Ok(true) | Err(Error::Proto(rs_pass_sync_proto::Error::Rollback))
    ));
    let read = transport.read(id, &auth, Some(&cut))?;
    assert_eq!(read.cursor, device.cursor);
    assert_eq!(read.raw.last(), frames.last());
    assert_eq!(read.frames.len(), 3);
    Ok(())
}
