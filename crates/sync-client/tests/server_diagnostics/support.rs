//! Scripted loopback HTTP peer and private protocol fixtures.

use std::io::{self, BufRead as _, BufReader, Read as _, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rs_pass_crypto::{KdfParams, Purpose, Salt, SigningKey, UserKeyset};
use rs_pass_model::{DeviceId, Hlc, ItemId, Record, Timestamp, VaultId};
use rs_pass_sync_client::{Login, ServerTransport};
use rs_pass_sync_proto::server::{self as wire, Challenge, Session, SessionRequest};
use rs_pass_sync_proto::{
    Cursor, DeviceCert, DeviceLabel, JoinInfo, Payload, SignedRecord, append_frame,
};
use tracing::Dispatch;

pub const PRIVATE: &str = "private-server-join-frame-certificate-registration";
pub const TOKEN: [u8; 32] = [0xa7; 32];
pub const NONCE: [u8; 32] = [0xb9; 32];
/// Guard both scoped capture and uncollected calls into the same tracing callsites.
pub(super) fn lock_capture() -> MutexGuard<'static, ()> {
    static CAPTURE_LOCK: Mutex<()> = Mutex::new(());
    CAPTURE_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct Fixture {
    pub vault: VaultId,
    pub device: DeviceId,
    pub user: SigningKey,
    pub key: SigningKey,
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
            key,
            cert,
            join,
            frames: vec![first, second],
            cursor,
        }
    }

    pub fn login(&self) -> Login<'_> {
        Login {
            device_id: self.device,
            device_key: &self.key,
            cert: self.cert.clone(),
        }
    }

    pub fn transport(&self, server: &Server) -> ServerTransport {
        ServerTransport::open(&server.url, self.vault)
            .expect("open")
            .log_in(&self.login())
            .expect("login")
    }

    pub fn chunk(&self, frames: Vec<u8>, first: Vec<u8>) -> wire::LogChunk {
        wire::LogChunk {
            head: self.cursor.into(),
            frames,
            first,
            base: None,
        }
    }

    pub fn assert_session(&self, request: &Request) {
        let session: SessionRequest = wire::decode(&request.body).expect("session request");
        assert_eq!(session.device_id, self.device);
        assert_eq!(session.nonce, NONCE);
        assert_eq!(
            session.cert,
            Some(self.cert.to_cbor().expect("certificate bytes"))
        );
        self.key
            .verifying_key()
            .verify(
                Purpose::Challenge,
                &wire::login_message(self.vault, self.device, &NONCE),
                &rs_pass_crypto::Signature::from_bytes(&session.signature),
            )
            .expect("unchanged login signature");
    }

    pub fn assert_private(&self, text: &str, url: &str) {
        for value in [
            PRIVATE.to_owned(),
            url.to_owned(),
            self.vault.to_string(),
            self.device.to_string(),
            format!("{:?}", self.cursor),
            format!("{:?}", self.join.user_public),
            format!("{:?}", self.join.wrapped_keyset),
            format!("{:?}", self.cert),
            format!("{NONCE:?}"),
            format!("{TOKEN:?}"),
            Base64UrlUnpadded::encode_string(&TOKEN),
        ] {
            assert!(
                !text.contains(&value),
                "diagnostic leaked protected fixture"
            );
        }
    }
}

pub struct Reply {
    method: &'static str,
    path: String,
    status: u16,
    body: Vec<u8>,
    location: Option<String>,
}

impl Reply {
    pub fn new(method: &'static str, path: impl Into<String>, status: u16, body: Vec<u8>) -> Self {
        Self {
            method,
            path: path.into(),
            status,
            body,
            location: None,
        }
    }

    pub fn redirect(method: &'static str, path: &str, location: String) -> Self {
        let mut reply = Self::new(method, path, 307, Vec::new());
        reply.location = Some(location);
        reply
    }

    pub fn cbor(
        method: &'static str,
        path: impl Into<String>,
        body: &impl minicbor::Encode<()>,
    ) -> Self {
        Self::new(
            method,
            path,
            200,
            wire::encode(body).expect("CBOR response"),
        )
    }

    pub fn error(
        method: &'static str,
        path: impl Into<String>,
        status: u16,
        code: wire::ErrorCode,
        head: Option<Cursor>,
    ) -> Self {
        Self::new(
            method,
            path,
            status,
            wire::encode(&wire::ErrorBody {
                code,
                head: head.map(Into::into),
            })
            .expect("error body"),
        )
    }
}

pub fn login_replies() -> Vec<Reply> {
    vec![
        Reply::cbor(
            "POST",
            "challenge",
            &Challenge {
                nonce: NONCE,
                expires_ms: 12345,
            },
        ),
        Reply::cbor(
            "POST",
            "session",
            &Session {
                token: TOKEN,
                expires_ms: 67890,
            },
        ),
    ]
}

#[derive(Debug)]
pub struct Request {
    pub headers: String,
    pub body: Vec<u8>,
}

pub struct Server {
    pub url: String,
    worker: Option<JoinHandle<Vec<Request>>>,
    count: usize,
}

impl Server {
    pub fn new(vault: VaultId, replies: Vec<Reply>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let count = replies.len();
        let worker = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for reply in replies {
                let (mut stream, _) = listener.accept().expect("accept");
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("read deadline");
                let mut reader = BufReader::new(stream.try_clone().expect("stream clone"));
                let mut line = String::new();
                if reader.read_line(&mut line).expect("request line") == 0 {
                    break;
                }
                let path = if reply.path.is_empty() {
                    format!("/v1/vaults/{vault}")
                } else {
                    format!("/v1/vaults/{vault}/{}", reply.path)
                };
                assert_eq!(line, format!("{} {path} HTTP/1.1\r\n", reply.method));
                let mut headers = String::new();
                let mut length = 0;
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).expect("header"), 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse().expect("body length");
                    }
                    headers.push_str(&line);
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).expect("request body");
                requests.push(Request { headers, body });
                write!(stream, "HTTP/1.1 {} Response\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n", reply.status, wire::CONTENT_TYPE, reply.body.len()).expect("response head");
                if let Some(location) = reply.location {
                    write!(stream, "location: {location}\r\n").expect("redirect target");
                }
                stream.write_all(b"\r\n").expect("end of headers");
                stream.write_all(&reply.body).expect("response body");
            }
            requests
        });
        Self {
            url,
            worker: Some(worker),
            count,
        }
    }

    pub fn finish(mut self) -> Vec<Request> {
        self.stop_accept();
        let requests = self
            .worker
            .take()
            .expect("worker")
            .join()
            .expect("HTTP worker");
        assert_eq!(requests.len(), self.count, "all scripted requests consumed");
        requests
    }

    fn stop_accept(&self) {
        let address = self.url.trim_start_matches("http://");
        drop(TcpStream::connect(address));
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop_accept();
    }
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
                .with_env_filter("off,rs_pass_sync_client=trace")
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

pub fn assert_events(text: &str, events: &[(&str, Option<&str>)]) {
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), events.len() * 2, "{text}");
    for (pair, (operation, cause)) in lines.as_chunks::<2>().0.iter().zip(events) {
        let outcome = if cause.is_some() {
            "failed"
        } else {
            "succeeded"
        };
        let suffix = cause.map_or_else(String::new, |cause| format!(" cause=\"{cause}\""));
        for (line, (expected_level, expected_fields)) in pair.iter().zip([
            (
                "DEBUG",
                format!("server transport operation started operation=\"{operation}\""),
            ),
            (
                if cause.is_some() { "WARN" } else { "DEBUG" },
                format!("server transport operation {outcome} operation=\"{operation}\"{suffix}"),
            ),
        ]) {
            let (level, fields) = line
                .split_once("rs_pass_sync_client::server_log: ")
                .expect("server event target");
            assert_eq!(level.trim(), expected_level);
            assert_eq!(fields, expected_fields);
        }
    }
}
