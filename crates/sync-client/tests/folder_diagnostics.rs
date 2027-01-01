//! Real folder operations keep paths, join data and signed log contents out of events.

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rs_pass_crypto::{KdfParams, Salt, SigningKey, UserKeyset, VerifyingKey};
use rs_pass_model::{DeviceId, Hlc, ItemId, Record, Timestamp, VaultId};
use rs_pass_sync_client::{Error, FolderTransport, Result, Transport};
use rs_pass_sync_proto::{
    Cursor, DeviceCert, DeviceLabel, JoinInfo, Payload, SignedRecord, append_frame,
};
use tracing::Dispatch;

const PRIVATE: &str = "private-folder-join-frame-and-device-label";
// Scoped subscriber registration rebuilds tracing's process-wide callsite interest cache.
static CAPTURE_LOCK: Mutex<()> = Mutex::new(());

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
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().expect("directory"),
            vault: VaultId::new_random(),
            user: SigningKey::generate().expect("user key"),
        }
    }

    fn user_key(&self) -> VerifyingKey {
        self.user.verifying_key()
    }

    fn transport(&self) -> Result<FolderTransport> {
        FolderTransport::open(self.dir.path(), self.vault)
    }

    fn log(&self, device: &Device) -> PathBuf {
        self.dir
            .path()
            .join(self.vault.to_string())
            .join("devices")
            .join(format!("{}.log", device.id))
    }
}

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("log buffer").write_all(bytes)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Capture {
    fn dispatch(&self) -> Dispatch {
        let writer = self.clone();
        Dispatch::new(
            tracing_subscriber::fmt()
                .with_env_filter("off,rs_pass_sync_client=trace")
                .with_ansi(false)
                .without_time()
                .with_writer(move || writer.clone())
                .finish(),
        )
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("log buffer").clone()).expect("UTF-8 log")
    }
}

fn join_info() -> JoinInfo {
    JoinInfo {
        user_id: [1; 16],
        salt: Salt::generate().expect("salt"),
        kdf: KdfParams::V1,
        wrapped_keyset: PRIVATE.as_bytes().to_vec(),
        user_public: UserKeyset::generate()
            .expect("keyset")
            .public_key()
            .expect("public key"),
        wrapped_vault_key: PRIVATE.as_bytes().to_vec(),
        wrapped_index_key: PRIVATE.as_bytes().to_vec(),
        revocations: Vec::new(),
        epoch: 1,
        retired: Vec::new(),
        entries: Vec::new(),
        signer: None,
        signature: None,
        checkpoint: None,
        checkpoint_acks: Vec::new(),
    }
}

fn device_frames(fx: &Fixture) -> (Device, Vec<Vec<u8>>) {
    let mut device = Device {
        id: DeviceId::new_random(),
        key: SigningKey::generate().expect("device key"),
        cursor: Cursor::START,
    };
    let cert = DeviceCert::issue(
        &fx.user,
        device.id,
        &device.key.verifying_key(),
        Timestamp(0),
        DeviceLabel::this_platform(Some(PRIVATE.to_owned())),
    )
    .expect("certificate");
    let record = Record {
        id: ItemId::new_random(),
        vault_id: fx.vault,
        hlc: Hlc::new(1, 0),
        device: device.id,
        deleted: false,
        item_key: PRIVATE.as_bytes().to_vec(),
        index: PRIVATE.as_bytes().to_vec(),
        secret: PRIVATE.as_bytes().to_vec(),
    };
    let signed = SignedRecord::sign(&device.key, record).expect("signed record");
    let (first, cursor) = append_frame(
        &device.key,
        &Cursor::START,
        fx.vault,
        device.id,
        Payload::DeviceCert(cert),
    )
    .expect("certificate frame");
    let (second, cursor) = append_frame(
        &device.key,
        &cursor,
        fx.vault,
        device.id,
        Payload::Record(signed),
    )
    .expect("record frame");
    device.cursor = cursor;
    (device, vec![first, second])
}

fn assert_private(text: &str, fx: &Fixture, device: &Device, join: &JoinInfo) {
    for value in [
        PRIVATE.to_owned(),
        fx.dir.path().display().to_string(),
        fx.log(device).display().to_string(),
        fx.vault.to_string(),
        device.id.to_string(),
        format!("{:?}", device.cursor),
        format!("{:?}", join.user_public),
        format!("{:?}", join.wrapped_keyset),
    ] {
        assert_ne!(value, "");
        assert!(
            !text.contains(&value),
            "diagnostic leaked protected fixture"
        );
    }
}

fn assert_successes(text: &str, operations: &[&str]) {
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), operations.len() * 2, "{text}");
    for (pair, operation) in lines.as_chunks::<2>().0.iter().zip(operations) {
        for (line, outcome) in pair.iter().zip(["started", "succeeded"]) {
            let (level, fields) = line
                .split_once("rs_pass_sync_client::folder_log: ")
                .expect("folder event target");
            assert_eq!(level.trim(), "DEBUG");
            assert_eq!(
                fields,
                format!("folder transport operation {outcome} operation=\"{operation}\"")
            );
        }
    }
}

fn assert_failures(text: &str, failures: &[(&str, &str)]) {
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), failures.len() * 2, "{text}");
    for (pair, (operation, cause)) in lines.as_chunks::<2>().0.iter().zip(failures) {
        for (line, (expected_level, expected_fields)) in pair.iter().zip([
            (
                "DEBUG",
                format!("folder transport operation started operation=\"{operation}\""),
            ),
            (
                "WARN",
                format!(
                    "folder transport operation failed operation=\"{operation}\" cause=\"{cause}\""
                ),
            ),
        ]) {
            let (level, fields) = line
                .split_once("rs_pass_sync_client::folder_log: ")
                .expect("folder event target");
            assert_eq!(level.trim(), expected_level);
            assert_eq!(fields, expected_fields);
        }
    }
}

#[test]
fn folder_success_and_join_noops_keep_contents_private() {
    let _capture_guard = CAPTURE_LOCK.lock().expect("capture lock");
    let fx = Fixture::new();
    let (device, frames) = device_frames(&fx);
    let mut join = join_info();
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || {
        let t = FolderTransport::open(fx.dir.path(), fx.vault).expect("folder");
        assert_eq!(
            FolderTransport::vaults(fx.dir.path()).expect("vaults"),
            vec![fx.vault]
        );
        assert!(t.read_join().expect("missing join").is_none());
        Transport::write_join(&t, &join).expect("write join");
        t.write_join(&join).expect("identical join is a noop");
        let bytes = join.to_cbor().expect("join bytes");
        assert_eq!(
            fs::read(t.root().join("vault.join")).expect("disk join"),
            bytes
        );
        assert_eq!(
            t.read_join()
                .expect("read join")
                .expect("join")
                .to_cbor()
                .expect("bytes"),
            bytes
        );
        join.epoch = 2;
        t.replace_join(&join).expect("replace join");
        assert_eq!(
            t.read_join()
                .expect("read replacement")
                .expect("join")
                .epoch,
            2
        );
        t.push(device.id, &fx.user_key(), &Cursor::START, &frames)
            .expect("push");
        assert_eq!(t.devices().expect("devices"), vec![device.id]);
        let read = Transport::read(&t, device.id, &fx.user_key(), None).expect("read");
        assert_eq!(read.raw, frames);
        assert_eq!(read.cursor, device.cursor);
        assert!(!read.incomplete_tail);
        assert_eq!(
            read.cert.expect("certificate").name.as_deref(),
            Some(PRIVATE)
        );
    });
    let text = capture.text();
    assert_successes(
        &text,
        &[
            "open",
            "vaults",
            "read_join",
            "write_join",
            "write_join",
            "read_join",
            "replace_join",
            "read_join",
            "push",
            "devices",
            "read",
        ],
    );
    assert_private(&text, &fx, &device, &join);
}

#[test]
fn folder_conflicts_and_corrupt_data_keep_original_errors_and_private_bytes() {
    let _capture_guard = CAPTURE_LOCK.lock().expect("capture lock");
    let fx = Fixture::new();
    let (device, frames) = device_frames(&fx);
    let t = fx.transport().expect("folder");
    let mut join = join_info();
    t.write_join(&join).expect("initial join");
    t.push(device.id, &fx.user_key(), &Cursor::START, &frames)
        .expect("initial log");
    let log_bytes = fs::read(fx.log(&device)).expect("log bytes");
    let join_bytes = fs::read(t.root().join("vault.join")).expect("join bytes");
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || {
        join.epoch = 2;
        assert!(matches!(t.write_join(&join), Err(Error::JoinExists)));
        assert_eq!(
            fs::read(t.root().join("vault.join")).expect("unchanged join"),
            join_bytes
        );
        assert!(matches!(
            t.push(device.id, &fx.user_key(), &Cursor::START, &frames),
            Err(Error::Diverged {
                on_disk: 2,
                expected: 0
            })
        ));
        assert_eq!(fs::read(fx.log(&device)).expect("unchanged log"), log_bytes);
        fs::write(t.root().join("vault.join"), PRIVATE).expect("corrupt join");
        assert!(matches!(t.read_join(), Err(Error::Proto(_))));
        let mut tampered = log_bytes;
        *tampered.last_mut().expect("signature byte") ^= 1;
        fs::write(fx.log(&device), tampered).expect("tamper log");
        assert!(matches!(
            t.read(device.id, &fx.user_key(), None),
            Err(Error::Proto(rs_pass_sync_proto::Error::Signature))
        ));
    });
    let text = capture.text();
    assert_failures(
        &text,
        &[
            ("write_join", "join_exists"),
            ("push", "diverged"),
            ("read_join", "proto"),
            ("read", "proto"),
        ],
    );
    assert_private(&text, &fx, &device, &join);
    assert!(!text.contains("signature or certificate check failed"));
    assert!(!text.contains("invalid CBOR"));
}

#[test]
fn folder_io_failures_do_not_log_paths_or_os_errors() {
    let _capture_guard = CAPTURE_LOCK.lock().expect("capture lock");
    let fx = Fixture::new();
    let (device, _) = device_frames(&fx);
    let t = fx.transport().expect("folder");
    let join = join_info();
    let blocked = fx.dir.path().join(PRIVATE);
    fs::write(&blocked, PRIVATE).expect("regular file blocks directory");
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || {
        assert!(matches!(
            FolderTransport::open(&blocked, fx.vault),
            Err(Error::Io { .. })
        ));
        assert!(matches!(
            FolderTransport::vaults(&blocked),
            Err(Error::Io { .. })
        ));
        assert!(matches!(
            t.read(device.id, &fx.user_key(), None),
            Err(Error::Io { .. })
        ));
        fs::remove_dir_all(t.root()).expect("remove folder");
        assert!(matches!(t.devices(), Err(Error::Io { .. })));
        assert!(matches!(t.replace_join(&join), Err(Error::Io { .. })));
    });
    let text = capture.text();
    assert_failures(
        &text,
        &[
            ("open", "io"),
            ("vaults", "io"),
            ("read", "io"),
            ("devices", "io"),
            ("replace_join", "io"),
        ],
    );
    assert_private(&text, &fx, &device, &join);
    assert!(!text.contains("No such file"));
    assert!(!text.contains("Not a directory"));
    assert!(!text.contains("os error"));
}
