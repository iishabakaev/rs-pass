//! Pulling a device log when one peer lies about it.

use std::collections::BTreeMap;
use std::sync::Arc;

use rs_pass_crypto::SigningKey;
use rs_pass_model::{DeviceId, Timestamp, VaultId};
use rs_pass_sync_client::Transport as _;
use rs_pass_sync_p2p::{LogSource, Node, NodeConfig};
use rs_pass_sync_proto::server::{DeviceHead, Head, Heads, LogChunk};
use rs_pass_sync_proto::{Cursor, DeviceCert, DeviceLabel, Payload, append_frame};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Serves one log of `frames`, or announces `lie` as its head and serves nothing.
#[derive(Debug)]
struct Source {
    device: DeviceId,
    frames: Vec<Vec<u8>>,
    head: Head,
    lie: bool,
}

impl LogSource for Source {
    fn allowed(&self, _vault: VaultId, _endpoint: &[u8; 32]) -> bool {
        true
    }

    fn join(&self, _vault: VaultId) -> Option<Vec<u8>> {
        None
    }

    fn heads(&self, _vault: VaultId) -> Option<Heads> {
        Some(Heads {
            devices: vec![DeviceHead {
                device_id: self.device,
                head: self.head,
            }],
            vault_seq: 0,
        })
    }

    fn chunk(
        &self,
        _vault: VaultId,
        _device: DeviceId,
        after: u64,
        _max: usize,
    ) -> Option<LogChunk> {
        let after = usize::try_from(after).ok()?;
        let frames = if self.lie {
            Vec::new()
        } else {
            self.frames.get(after..).unwrap_or_default().concat()
        };
        let first = match after {
            0 => Vec::new(),
            _ => self.frames.first().cloned().unwrap_or_default(),
        };
        Some(LogChunk {
            head: self.head,
            first,
            frames,
            base: None,
        })
    }
}

fn node(source: Source) -> rs_pass_sync_p2p::Result<Node> {
    let seed = *SigningKey::generate()?.transport_seed();
    Node::start(&seed, &NodeConfig::default(), Arc::new(source))
}

#[test]
fn peer_announcing_a_head_it_does_not_serve_does_not_block_the_log() -> TestResult {
    let (user, key) = (SigningKey::generate()?, SigningKey::generate()?);
    let (vault, device) = (VaultId::new_random(), DeviceId::new_random());
    let cert = DeviceCert::issue(
        &user,
        device,
        &key.verifying_key(),
        Timestamp(1),
        DeviceLabel::this_platform(None),
    )?;
    let (frame, cursor) = append_frame(
        &key,
        &Cursor::START,
        vault,
        device,
        Payload::DeviceCert(cert),
    )?;
    let honest = node(Source {
        device,
        frames: vec![frame],
        head: cursor.into(),
        lie: false,
    })?;
    let liar = node(Source {
        device,
        frames: Vec::new(),
        head: Head {
            seq: 1_000,
            hash: [7; 32],
        },
        lie: true,
    })?;
    let reader = node(Source {
        device: DeviceId::new_random(),
        frames: Vec::new(),
        head: Cursor::START.into(),
        lie: false,
    })?;
    let transport = reader.transport(vault, vec![liar.addr(), honest.addr()]);
    let pulled = transport.pull(
        DeviceId::new_random(),
        &user.verifying_key(),
        &BTreeMap::new(),
    )?;
    let read = pulled
        .into_iter()
        .find(|p| p.device == device)
        .ok_or("device not pulled")?
        .read?;
    assert_eq!(read.cursor, cursor);
    assert!(read.cert.is_some());
    drop(transport);
    // At once: each waits for its connections to close.
    std::thread::scope(|s| {
        for n in [honest, liar, reader] {
            s.spawn(move || n.shutdown());
        }
    });
    Ok(())
}
