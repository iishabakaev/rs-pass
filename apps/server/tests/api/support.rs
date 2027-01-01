//! In-process server, HTTP client and signed fixtures built with sync-proto.

use std::sync::Arc;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use reqwest::StatusCode;
use reqwest::blocking::{Client, RequestBuilder, Response};
use rs_pass_crypto::{KdfParams, Purpose, Salt, SigningKey, UserKeyset};
use rs_pass_model::{DeviceId, Hlc, ItemId, Record, Timestamp, VaultId};
use rs_pass_server::Config;
use rs_pass_sync_proto::server::{
    self as wire, Challenge, ChallengeRequest, ErrorBody, ErrorCode, Head, PushRequest, Session,
    SessionRequest, login_message,
};
use rs_pass_sync_proto::{
    Cursor, DeviceCert, DeviceLabel, DeviceRevocation, JoinInfo, Payload, SignedRecord,
    append_frame,
};

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Server on 127.0.0.1:<random> in a background runtime; stops when dropped.
pub struct Server {
    pub addr: std::net::SocketAddr,
    pub base: String,
    pub http: Client,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    /// Certificate and key files, read by the server after `start` returns.
    _tls_files: Option<tempfile::TempDir>,
}

impl Server {
    pub fn start(config: Config) -> TestResult<Self> {
        Self::spawn(config, "http", rustls::RootCertStore::empty(), None)
    }

    /// HTTPS with a fresh self-signed certificate for 127.0.0.1; `http` trusts only it.
    pub fn start_tls(config: Config) -> TestResult<Self> {
        let certified = rcgen::generate_simple_self_signed(["127.0.0.1".to_owned()])?;
        let dir = tempfile::tempdir()?;
        let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
        std::fs::write(&cert, certified.cert.pem())?;
        std::fs::write(&key, certified.signing_key.serialize_pem())?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certified.cert.der().clone())?;
        let config = Config {
            tls_cert: Some(cert),
            tls_key: Some(key),
            ..config
        };
        Self::spawn(config, "https", roots, Some(dir))
    }

    fn spawn(
        config: Config,
        scheme: &str,
        roots: rustls::RootCertStore,
        tls_files: Option<tempfile::TempDir>,
    ) -> TestResult<Self> {
        let (addr_tx, addr_rx) = std::sync::mpsc::channel();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind");
                addr_tx
                    .send(listener.local_addr().expect("addr"))
                    .expect("send");
                let shutdown = async {
                    let _ = stopped.await;
                };
                rs_pass_server::serve_until(listener, config, shutdown)
                    .await
                    .expect("serve");
            });
        });
        let addr = addr_rx.recv()?;
        Ok(Self {
            addr,
            base: format!("{scheme}://{addr}/v1"),
            http: client(roots)?,
            stop: Some(stop),
            thread: Some(thread),
            _tls_files: tls_files,
        })
    }

    pub fn memory() -> TestResult<Self> {
        Self::start(memory_config())
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}/{path}", self.base)
    }

    pub fn vault_url(&self, vault: VaultId, path: &str) -> String {
        self.url(&format!("vaults/{vault}/{path}"))
    }

    pub fn put_join(
        &self,
        vault: VaultId,
        join: &JoinInfo,
        token: Option<&str>,
    ) -> TestResult<Response> {
        let mut put = self
            .http
            .put(self.vault_url(vault, "join"))
            .body(join.to_cbor()?);
        if let Some(token) = token {
            put = put.header(wire::REGISTRATION_HEADER, token);
        }
        Ok(put.send()?)
    }

    pub fn challenge(&self, vault: VaultId, device: DeviceId) -> TestResult<Challenge> {
        let body = wire::encode(&ChallengeRequest { device_id: device })?;
        let response = self
            .http
            .post(self.vault_url(vault, "challenge"))
            .body(body)
            .send()?;
        assert_eq!(response.status(), StatusCode::OK);
        Ok(wire::decode(&response.bytes()?)?)
    }

    pub fn session(&self, vault: VaultId, request: &SessionRequest) -> TestResult<Response> {
        let body = wire::encode(request)?;
        Ok(self
            .http
            .post(self.vault_url(vault, "session"))
            .body(body)
            .send()?)
    }

    /// Challenge, sign, session; returns the bearer token.
    pub fn login(&self, vault: &Vault, device: &Device) -> TestResult<String> {
        let request = device.answer(vault.id, &self.challenge(vault.id, device.id)?, true);
        let response = self.session(vault.id, &request)?;
        assert_eq!(response.status(), StatusCode::OK, "login");
        let session: Session = wire::decode(&response.bytes()?)?;
        Ok(Base64UrlUnpadded::encode_string(&session.token))
    }

    pub fn authed(request: RequestBuilder, token: &str) -> TestResult<Response> {
        Ok(request.bearer_auth(token).send()?)
    }

    pub fn push(
        &self,
        token: &str,
        vault: VaultId,
        device: DeviceId,
        expected: Cursor,
        frames: &[Vec<u8>],
    ) -> TestResult<Response> {
        let body = wire::encode(&PushRequest {
            expected: expected.into(),
            frames: frames.concat(),
        })?;
        let url = self.vault_url(vault, &format!("devices/{device}/log"));
        Self::authed(self.http.post(url).body(body), token)
    }

    pub fn mirror(
        &self,
        token: &str,
        vault: VaultId,
        author: &Device,
        expected: Cursor,
        frames: &[Vec<u8>],
    ) -> TestResult<Response> {
        let request = wire::MirrorRequest {
            push: PushRequest {
                expected: expected.into(),
                frames: frames.concat(),
            },
            certificate: author.cert.to_cbor()?,
        };
        let url = self.vault_url(vault, &format!("devices/{}/mirror", author.id));
        Self::authed(self.http.post(url).body(wire::encode(&request)?), token)
    }

    pub fn pull(
        &self,
        token: &str,
        vault: VaultId,
        device: DeviceId,
        after: u64,
    ) -> TestResult<Response> {
        let url = self.vault_url(vault, &format!("devices/{device}/log?after={after}"));
        Self::authed(self.http.get(url), token)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// In-memory SQLite, or the database in `RS_PASS_TEST_POSTGRES_URL` (e.g. Postgres;
/// tests use random vault ids, so one database serves all).
pub fn memory_config() -> Config {
    let database_url =
        std::env::var("RS_PASS_TEST_POSTGRES_URL").unwrap_or_else(|_| "sqlite::memory:".to_owned());
    Config {
        database_url,
        ..Config::default()
    }
}

/// Exercise the production TLS policy with test roots in place of platform trust.
pub fn client(roots: rustls::RootCertStore) -> TestResult<Client> {
    let mut tls = rs_pass_tls::client()?;
    if !roots.is_empty() {
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(tls.crypto_provider()),
        )
        .build()?;
        tls.dangerous().set_certificate_verifier(verifier);
    }
    // No HTTP(S)_PROXY: a local proxy would answer for the server.
    Ok(Client::builder()
        .no_proxy()
        .tls_backend_preconfigured(tls)
        .build()?)
}

/// Error code of a failed response.
pub fn code(response: Response) -> TestResult<(StatusCode, ErrorCode, Option<Head>)> {
    let status = response.status();
    assert!(
        response
            .headers()
            .get("x-rs-pass-error-code")
            .is_some_and(|code| code.as_bytes().starts_with(b"SRV-SYNC-SRV-"))
    );
    let body: ErrorBody = wire::decode(&response.bytes()?)?;
    Ok((status, body.code, body.head))
}

/// User, join file and id of one vault.
pub struct Vault {
    pub id: VaultId,
    pub user: UserKeyset,
    pub join: JoinInfo,
}

impl Vault {
    pub fn new() -> TestResult<Self> {
        let user = UserKeyset::generate()?;
        let mut join = JoinInfo {
            user_id: [3; 16],
            salt: Salt::generate()?,
            kdf: KdfParams::V1,
            wrapped_keyset: vec![1, 2, 3],
            user_public: user.public_key()?,
            wrapped_vault_key: vec![4; 40],
            wrapped_index_key: vec![5; 73],
            revocations: Vec::new(),
            epoch: 1,
            retired: Vec::new(),
            entries: Vec::new(),
            signer: None,
            signature: None,
            checkpoint: None,
            checkpoint_acks: Vec::new(),
        };
        join.sign(user.signing_key())?;
        Ok(Self {
            id: VaultId::new_random(),
            user,
            join,
        })
    }

    /// Next join file: `edit` applied, re-signed by the user.
    pub fn next_join(&self, edit: impl FnOnce(&mut JoinInfo)) -> TestResult<JoinInfo> {
        let mut join = self.join.clone();
        edit(&mut join);
        join.sign(self.user.signing_key())?;
        Ok(join)
    }

    pub fn revocation(
        &self,
        device: DeviceId,
        accepted_until: u64,
    ) -> TestResult<DeviceRevocation> {
        Ok(DeviceRevocation::issue(
            self.user.signing_key(),
            device,
            accepted_until,
            Timestamp(9),
        )?)
    }

    pub fn device(&self) -> TestResult<Device> {
        Device::new(self, DeviceId::new_random())
    }
}

/// Device with its key, certificate and own log.
pub struct Device {
    pub id: DeviceId,
    pub key: SigningKey,
    pub cert: DeviceCert,
    vault: VaultId,
    pub cursor: Cursor,
    /// Item ids of the records made so far, in order.
    pub items: Vec<ItemId>,
}

impl Device {
    pub fn new(vault: &Vault, id: DeviceId) -> TestResult<Self> {
        Self::certified_by(vault.id, vault.user.signing_key(), None, id)
    }

    /// Certificate by `user`'s key, naming member `user_id` (`None` = creator).
    pub fn certified_by(
        vault: VaultId,
        user: &SigningKey,
        user_id: Option<[u8; 16]>,
        id: DeviceId,
    ) -> TestResult<Self> {
        let key = SigningKey::generate()?;
        let cert = DeviceCert::issue_as(
            user,
            user_id,
            id,
            &key.verifying_key(),
            Timestamp(1),
            DeviceLabel::this_platform(Some("test".to_owned())),
        )?;
        Ok(Self {
            id,
            key,
            cert,
            vault,
            cursor: Cursor::START,
            items: Vec::new(),
        })
    }

    /// Next frame carrying `payload`, advancing the cursor.
    pub fn frame(&mut self, payload: Payload) -> TestResult<Vec<u8>> {
        let (frame, next) = append_frame(&self.key, &self.cursor, self.vault, self.id, payload)?;
        self.cursor = next;
        Ok(frame)
    }

    pub fn answer(&self, vault: VaultId, challenge: &Challenge, with_cert: bool) -> SessionRequest {
        let message = login_message(vault, self.id, &challenge.nonce);
        SessionRequest {
            device_id: self.id,
            nonce: challenge.nonce,
            signature: self.key.sign(Purpose::Challenge, &message).to_bytes(),
            cert: with_cert.then(|| self.cert.to_cbor().expect("cert encodes")),
        }
    }

    /// Next `count` frames of this device's log (frame 1 = certificate), advancing the cursor.
    pub fn frames(&mut self, count: usize) -> TestResult<Vec<Vec<u8>>> {
        self.frames_sized(count, 200)
    }

    /// As [`Self::frames`], records with `secret_len` bytes of ciphertext.
    pub fn frames_sized(&mut self, count: usize, secret_len: usize) -> TestResult<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        for _ in 0..count {
            let payload = if self.cursor.seq == 0 {
                Payload::DeviceCert(self.cert.clone())
            } else {
                let id = ItemId::new_random();
                self.items.push(id);
                let record = Record {
                    id,
                    vault_id: self.vault,
                    hlc: Hlc::new(self.cursor.seq, 0),
                    device: self.id,
                    deleted: false,
                    item_key: vec![1; 40],
                    index: vec![2; 100],
                    secret: vec![3; secret_len],
                };
                Payload::Record(SignedRecord::sign(&self.key, record)?)
            };
            let (frame, next) =
                append_frame(&self.key, &self.cursor, self.vault, self.id, payload)?;
            out.push(frame);
            self.cursor = next;
        }
        Ok(out)
    }
}

/// Vault created on `server`, one device logged in.
pub fn vault_with_device(server: &Server) -> TestResult<(Vault, Device, String)> {
    create_with_device(server, Vault::new()?)
}

/// `vault` created on `server`, one device logged in.
pub fn create_with_device(server: &Server, vault: Vault) -> TestResult<(Vault, Device, String)> {
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::CREATED
    );
    let device = vault.device()?;
    let token = server.login(&vault, &device)?;
    Ok((vault, device, token))
}
