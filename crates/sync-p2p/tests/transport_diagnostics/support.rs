//! Loopback protocol peer, signed private fixtures and exact diagnostic assertions.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use base32ct::{Base32Unpadded, Encoding as _};
use rs_pass_crypto::{KdfParams, Salt, SigningKey, UserKeyset};
use rs_pass_model::{DeviceId, Hlc, ItemId, Record, Timestamp, VaultId};
use rs_pass_sync_p2p::{LogSource, Node, NodeConfig};
use rs_pass_sync_proto::server::{DeviceHead, Heads, LogChunk};
use rs_pass_sync_proto::{
    Cursor, DeviceCert, DeviceLabel, JoinInfo, Payload, SignedRecord, append_frame,
};
use tracing::Dispatch;

pub const PRIVATE: &str = "private-p2p-join-frame-device-label";
// Scoped subscribers rebuild tracing's process-wide callsite interest cache.
pub static CAPTURE_LOCK: Mutex<()> = Mutex::new(());

pub struct Fixture {
    pub vault: VaultId,
    pub device: DeviceId,
    pub user: SigningKey,
    pub cert: DeviceCert,
    pub join: JoinInfo,
    pub frames: Vec<Vec<u8>>,
    pub cursor: Cursor,
}

impl Fixture {
    pub fn new() -> Self {
        let vault = VaultId::new_random();
        let device = DeviceId::new_random();
        let user = SigningKey::generate().expect("user key");
        let key = SigningKey::generate().expect("device key");
        let cert = DeviceCert::issue(
            &user,
            device,
            &key.verifying_key(),
            Timestamp(0),
            DeviceLabel::this_platform(Some(PRIVATE.to_owned())),
        )
        .expect("certificate");
        let join = JoinInfo {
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
        };
        let record = Record {
            id: ItemId::new_random(),
            vault_id: vault,
            hlc: Hlc::new(1, 0),
            device,
            deleted: false,
            item_key: PRIVATE.as_bytes().to_vec(),
            index: PRIVATE.as_bytes().to_vec(),
            secret: PRIVATE.as_bytes().to_vec(),
        };
        let signed = SignedRecord::sign(&key, record).expect("record signature");
        let (first, cursor) = append_frame(
            &key,
            &Cursor::START,
            vault,
            device,
            Payload::DeviceCert(cert.clone()),
        )
        .expect("certificate frame");
        let (second, cursor) = append_frame(&key, &cursor, vault, device, Payload::Record(signed))
            .expect("record frame");
        Self {
            vault,
            device,
            user,
            cert,
            join,
            frames: vec![first, second],
            cursor,
        }
    }

    pub fn source(&self, reader: &Node) -> Source {
        Source {
            vault: self.vault,
            device: self.device,
            reader: reader.id(),
            allow: true,
            join: Some(self.join.to_cbor().expect("join bytes")),
            frames: self.frames.clone(),
            head: self.cursor,
            calls: Arc::default(),
        }
    }

    pub fn assert_private(&self, text: &str, nodes: &[&Node]) {
        let mut private = vec![
            PRIVATE.to_owned(),
            self.vault.to_string(),
            self.device.to_string(),
            format!("{:?}", self.cursor),
            format!("{:?}", self.cert),
            format!("{:?}", self.join.user_public),
            format!("{:?}", self.join.wrapped_keyset),
            Base32Unpadded::encode_string(&self.join.to_cbor().expect("join")),
        ];
        for frame in &self.frames {
            private.push(format!("{frame:?}"));
            private.push(Base32Unpadded::encode_string(frame));
        }
        for node in nodes {
            let addr = node.addr();
            private.push(format!("{:?}", addr.id));
            private.push(
                iroh::PublicKey::from_bytes(&addr.id)
                    .expect("endpoint key")
                    .to_string(),
            );
            private.extend(addr.addrs);
        }
        for value in private {
            assert_ne!(value, "");
            assert!(
                !text.contains(&value),
                "diagnostic leaked protected fixture"
            );
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    Join,
    Heads,
    Chunk(u64),
}

#[derive(Debug, Clone)]
pub struct Source {
    vault: VaultId,
    device: DeviceId,
    reader: [u8; 32],
    pub allow: bool,
    pub join: Option<Vec<u8>>,
    pub frames: Vec<Vec<u8>>,
    pub head: Cursor,
    pub calls: Arc<Mutex<Vec<Call>>>,
}

impl LogSource for Source {
    fn allowed(&self, vault: VaultId, endpoint: &[u8; 32]) -> bool {
        self.allow && vault == self.vault && endpoint == &self.reader
    }

    fn join(&self, _vault: VaultId) -> Option<Vec<u8>> {
        self.calls.lock().expect("calls").push(Call::Join);
        self.join.clone()
    }

    fn heads(&self, _vault: VaultId) -> Option<Heads> {
        self.calls.lock().expect("calls").push(Call::Heads);
        Some(Heads {
            devices: vec![DeviceHead {
                device_id: self.device,
                head: self.head.into(),
            }],
            vault_seq: 0,
        })
    }

    fn chunk(
        &self,
        _vault: VaultId,
        device: DeviceId,
        after: u64,
        _max: usize,
    ) -> Option<LogChunk> {
        assert_eq!(device, self.device);
        self.calls.lock().expect("calls").push(Call::Chunk(after));
        // One frame per response forces verified pagination without large fixtures.
        let frames = self
            .frames
            .get(usize::try_from(after).ok()?)
            .cloned()
            .unwrap_or_default();
        let first = if after == 0 {
            Vec::new()
        } else {
            self.frames.first().cloned().unwrap_or_default()
        };
        Some(LogChunk {
            head: self.head.into(),
            first,
            frames,
            base: None,
        })
    }
}

#[derive(Debug)]
struct NoLogs;
impl LogSource for NoLogs {
    fn allowed(&self, _vault: VaultId, _endpoint: &[u8; 32]) -> bool {
        false
    }
    fn join(&self, _vault: VaultId) -> Option<Vec<u8>> {
        None
    }
    fn heads(&self, _vault: VaultId) -> Option<Heads> {
        None
    }
    fn chunk(
        &self,
        _vault: VaultId,
        _device: DeviceId,
        _after: u64,
        _max: usize,
    ) -> Option<LogChunk> {
        None
    }
}

pub fn reader() -> Node {
    node(NoLogs)
}

pub fn node(source: impl LogSource) -> Node {
    let key = SigningKey::generate().expect("endpoint key");
    let config = NodeConfig {
        bind: Some("127.0.0.1:0".parse().expect("loopback")),
        ..NodeConfig::default()
    };
    Node::start(&key.transport_seed(), &config, Arc::new(source)).expect("loopback endpoint")
}

pub fn shutdown(nodes: Vec<Node>) {
    std::thread::scope(|scope| {
        for node in nodes {
            scope.spawn(move || node.shutdown());
        }
    });
}

#[derive(Clone, Default)]
pub struct Capture(Arc<Mutex<Vec<u8>>>);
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
    pub fn dispatch(&self) -> Dispatch {
        let writer = self.clone();
        Dispatch::new(
            tracing_subscriber::fmt()
                .with_env_filter("off,rs_pass_sync_p2p=trace")
                .with_ansi(false)
                .without_time()
                .with_writer(move || writer.clone())
                .finish(),
        )
    }
    pub fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("log buffer").clone()).expect("UTF-8 log")
    }
}

pub fn assert_events(text: &str, events: &[(&str, &str, Option<&str>)]) {
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), events.len(), "{text}");
    for (line, (operation, outcome, cause)) in lines.iter().zip(events) {
        let (level, fields) = line
            .split_once("rs_pass_sync_p2p::transport_log: ")
            .expect("transport target");
        assert_eq!(level.trim(), if cause.is_some() { "WARN" } else { "DEBUG" });
        let suffix = cause.map_or_else(String::new, |cause| format!(" cause=\"{cause}\""));
        assert_eq!(
            fields,
            format!("P2P transport operation {outcome} operation=\"{operation}\"{suffix}")
        );
    }
}
