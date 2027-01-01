//! Server transport: same join file and device logs over HTTPS (`docs/tech/sync.md`
//! § Server transport). Blocking; do not call from inside an async runtime.

mod account_discovery;
mod http;
mod sharing;

pub use account_discovery::AccountLookup;
pub use sharing::ShareLink;

use base64ct::{Base64UrlUnpadded, Encoding};
use reqwest::blocking::{Client, ClientBuilder};
use rs_pass_crypto::{Purpose, SigningKey};
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::Authority;
use rs_pass_sync_proto::server::{
    self as wire, AuditPage, Challenge, ChallengeRequest, Heads, LogChunk, MirrorRequest,
    PushRequest, PushResponse, Session, SessionRequest, VaultUsage,
};
use rs_pass_sync_proto::{Cursor, DeviceCert, JoinInfo, LogRead, continue_log};
use secrecy::{ExposeSecret, SecretString};
use url::Url;
use zeroize::Zeroizing;

use crate::{Error, Result, Transport};

fn accepted_head(response: PushResponse, previous: Cursor, frames: &[Vec<u8>]) -> Result<Cursor> {
    let wanted = match frames.last() {
        Some(last) => {
            let seq = u64::try_from(frames.len())
                .ok()
                .and_then(|count| previous.seq.checked_add(count))
                .ok_or(rs_pass_sync_proto::Error::Fork)?;
            rs_pass_sync_proto::frame_cursor(last, seq)?
        }
        None => previous,
    };
    if Cursor::from(response.head) != wanted {
        return Err(rs_pass_sync_proto::Error::Fork.into());
    }
    Ok(wanted)
}

/// How this device logs in: its id, device key and user-signed certificate.
#[derive(Debug)]
pub struct Login<'a> {
    pub device_id: DeviceId,
    pub device_key: &'a SigningKey,
    pub cert: DeviceCert,
}

/// One vault on a sync server.
pub struct ServerTransport {
    http: Client,
    /// `…/v1/vaults/<vault_id>/`
    base: Url,
    vault_id: VaultId,
    registration: Option<SecretString>,
    token: Option<Zeroizing<String>>,
}

impl core::fmt::Debug for ServerTransport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerTransport")
            .field("vault_id", &self.vault_id)
            .finish_non_exhaustive()
    }
}

impl ServerTransport {
    /// Whether two settings address the same relay API, including its path prefix.
    ///
    /// # Errors
    /// [`Error::ServerUrl`] for an unusable server address.
    pub fn same_server(left: &str, right: &str) -> Result<bool> {
        Ok(http::api_base(left)? == http::api_base(right)?)
    }

    /// Unauthenticated access (join file only) to `vault_id` on `server` (`https://…`;
    /// `http://` only for loopback).
    ///
    /// # Errors
    /// [`Error::ServerUrl`] on an unusable URL, [`Error::TlsSetup`].
    pub fn open(server: &str, vault_id: VaultId) -> Result<Self> {
        Self::open_with(server, vault_id, |client| client)
    }

    /// As [`Self::open`], the HTTP client adjusted by `tune` (tests: a short connect timeout).
    fn open_with(
        server: &str,
        vault_id: VaultId,
        tune: impl FnOnce(ClientBuilder) -> ClientBuilder,
    ) -> Result<Self> {
        crate::server_log::run("open", || {
            let api = http::api_base(server)?;
            let base = api
                .join(&format!("vaults/{vault_id}/"))
                .map_err(|_| Error::ServerUrl)?;
            Ok(Self {
                http: tune(http::builder(&api)?)
                    .build()
                    .map_err(|_| Error::TlsSetup)?,
                base,
                vault_id,
                registration: None,
                token: None,
            })
        })
    }

    /// Log in as this device (challenge signed by the device key); needed for log access.
    /// The session lasts about an hour; a sync that outlives it fails with
    /// [`Error::Unauthorized`] and is retried by the caller.
    ///
    /// # Errors
    /// [`Error::Revoked`], [`Error::Unauthorized`], network errors.
    pub fn log_in(mut self, login: &Login<'_>) -> Result<Self> {
        crate::server_log::run("log_in", || {
            self.token = Some(self.session(login)?);
            Ok(self)
        })
    }

    /// Token the server asks for before it stores a new vault.
    #[must_use]
    pub fn with_registration(mut self, token: Option<SecretString>) -> Self {
        self.registration = token;
        self
    }

    /// Server-reported storage and device usage, without syncing records.
    /// `None` means the server does not support the endpoint (HTTP 404, 405 or 501).
    ///
    /// # Errors
    /// Authentication, network, malformed response and other server errors.
    pub fn usage(&self) -> Result<Option<VaultUsage>> {
        crate::server_log::run("usage", || {
            let response = self.authed("read usage", self.http.get(self.url("usage")?));
            match response {
                Ok(response) => http::decode("read usage", response).map(Some),
                Err(Error::Server {
                    status: 404 | 405 | 501,
                    ..
                }) => Ok(None),
                Err(error) => Err(error),
            }
        })
    }

    /// Access audit of the vault: log reads after `after_ms` (Unix ms), oldest first, at most
    /// `limit` (server cap 5000). Owners only (`docs/tech/machine-secrets.md` § Access audit).
    ///
    /// # Errors
    /// [`Error::Server`] with status 403 for a non-owner, [`Error::Unauthorized`] without a
    /// session, network errors.
    pub fn audit(&self, after_ms: u64, limit: u32) -> Result<AuditPage> {
        crate::server_log::run("audit", || {
            let url = self.url(&format!("audit?after={after_ms}&limit={limit}"))?;
            http::decode("read audit", self.authed("read audit", self.http.get(url))?)
        })
    }

    /// Forward original signed frames as the logged-in device. Returns the head the relay
    /// accepted so the caller can checkpoint this destination independently.
    ///
    /// # Errors
    /// Network, certificate, authorization, quota or compare-and-append errors.
    pub fn mirror(
        &self,
        author: &DeviceCert,
        expected: Cursor,
        frames: &[Vec<u8>],
    ) -> Result<Cursor> {
        crate::server_log::run("mirror", || self.mirror_log(author, expected, frames))
    }

    fn mirror_log(
        &self,
        author: &DeviceCert,
        expected: Cursor,
        frames: &[Vec<u8>],
    ) -> Result<Cursor> {
        if frames.is_empty() {
            return Err(rs_pass_sync_proto::Error::Format {
                what: "mirrored log",
                reason: "empty append".into(),
            }
            .into());
        }
        let request = MirrorRequest {
            push: PushRequest {
                expected: expected.into(),
                frames: frames.concat(),
            },
            certificate: author.to_cbor()?,
        };
        let url = self.url(&format!("devices/{}/mirror", author.device_id))?;
        let post = http::cbor(
            self.http.post(url).timeout(http::TRANSFER_TIMEOUT),
            &request,
        )?;
        let response: PushResponse = http::decode("mirror log", self.authed("mirror log", post)?)?;
        accepted_head(response, expected, frames)
    }

    /// Delete the vault and all its data on the server (owner devices only).
    ///
    /// # Errors
    /// [`Error::Server`] with status 403 for a non-owner or 404 if already gone,
    /// [`Error::Unauthorized`] without a session, network errors.
    pub fn delete_vault(&self) -> Result<()> {
        crate::server_log::run("delete_vault", || {
            let url = self.url(&format!("../{}", self.vault_id))?;
            self.authed("delete vault", self.http.delete(url)).map(drop)
        })
    }

    fn url(&self, path: &str) -> Result<Url> {
        self.base.join(path).map_err(|_| Error::ServerUrl)
    }

    fn session(&self, login: &Login<'_>) -> Result<Zeroizing<String>> {
        let request = ChallengeRequest {
            device_id: login.device_id,
        };
        let post = self.http.post(self.url("challenge")?);
        let challenge: Challenge =
            http::decode("login", http::send("login", http::cbor(post, &request)?)?)?;
        let message = wire::login_message(self.vault_id, login.device_id, &challenge.nonce);
        let request = SessionRequest {
            device_id: login.device_id,
            nonce: challenge.nonce,
            signature: login
                .device_key
                .sign(Purpose::Challenge, &message)
                .to_bytes(),
            cert: Some(login.cert.to_cbor()?),
        };
        let post = self.http.post(self.url("session")?);
        let session: Session =
            http::decode("login", http::send("login", http::cbor(post, &request)?)?)?;
        Ok(Zeroizing::new(Base64UrlUnpadded::encode_string(
            &session.token,
        )))
    }

    /// Send with the session token.
    fn authed(
        &self,
        op: &'static str,
        request: reqwest::blocking::RequestBuilder,
    ) -> Result<reqwest::blocking::Response> {
        let token = self.token.as_ref().ok_or(Error::Unauthorized)?;
        http::send(op, request.bearer_auth(token.as_str()))
    }

    fn chunk(&self, device: DeviceId, after: u64) -> Result<LogChunk> {
        let url = self.url(&format!("devices/{device}/log?after={after}"))?;
        http::decode(
            "read device log",
            self.authed(
                "read device log",
                self.http.get(url).timeout(http::TRANSFER_TIMEOUT),
            )?,
        )
    }

    fn put_join(&self, op: &'static str, join: &JoinInfo) -> Result<()> {
        let mut put = self
            .http
            .put(self.url("join")?)
            .header(reqwest::header::CONTENT_TYPE, wire::CONTENT_TYPE)
            .body(join.to_cbor()?);
        if let Some(token) = &self.registration {
            put = put.header(wire::REGISTRATION_HEADER, token.expose_secret());
        }
        http::send(op, put).map(drop)
    }
}

impl Transport for ServerTransport {
    fn read_activity(
        &self,
        device: DeviceId,
        _: &rs_pass_sync_proto::membership::Roster,
    ) -> Result<Option<Vec<u8>>> {
        use std::io::Read as _;
        let url = self.url(&format!("devices/{device}/human-activity"))?;
        let response = match self.authed("read human activity", self.http.get(url)) {
            Ok(response) => response,
            Err(Error::Server {
                status: 404 | 405 | 501,
                ..
            }) => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        response
            .take(rs_pass_sync_proto::activity::MAX_ACTIVITY_PACKET as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(crate::io("read human activity"))?;
        Ok(Some(bytes))
    }

    fn publish_activity(
        &self,
        device: DeviceId,
        _: &rs_pass_sync_proto::membership::Roster,
        bytes: &[u8],
    ) -> Result<i64> {
        let url = self.url(&format!("devices/{device}/human-activity"))?;
        match self.authed(
            "publish human activity",
            self.http
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/cbor")
                .body(bytes.to_vec()),
        ) {
            Ok(response) => http::decode("publish human activity", response),
            Err(Error::Server {
                status: 404 | 405 | 501,
                ..
            }) => Ok(0),
            Err(error) => Err(error),
        }
    }

    fn prune_own(
        &self,
        device: DeviceId,
        _: &dyn Authority,
        checkpoint: rs_pass_sync_proto::CheckpointRef,
        _: Cursor,
        expected: Cursor,
        _: &rs_pass_sync_proto::RetainedProof,
    ) -> Result<bool> {
        crate::server_log::run("prune", || {
            let url = self.url(&format!("devices/{device}/prune"))?;
            let request = wire::PruneRequest {
                checkpoint,
                expected: expected.into(),
            };
            let post = http::cbor(
                self.http.post(url).timeout(http::TRANSFER_TIMEOUT),
                &request,
            )?;
            http::decode(
                "reclaim log prefix",
                self.authed("reclaim log prefix", post)?,
            )
        })
    }

    fn retained_checkpoint(&self) -> Result<Option<rs_pass_sync_proto::RetainedProof>> {
        crate::server_log::run("retained_checkpoint", || {
            let builder = self
                .http
                .get(self.url("retained-checkpoint")?)
                .timeout(http::TRANSFER_TIMEOUT);
            match self.authed("read retained checkpoint", builder) {
                Ok(response) => http::decode("read retained checkpoint", response).map(Some),
                Err(Error::Server {
                    status: 404 | 405 | 501,
                    ..
                }) => Ok(None),
                Err(error) => Err(error),
            }
        })
    }

    fn seed_retained(
        &self,
        device: DeviceId,
        _: &dyn Authority,
        base: Cursor,
        first: &[u8],
        proof: &rs_pass_sync_proto::RetainedProof,
    ) -> Result<()> {
        let url = self.url(&format!("devices/{device}/seed"))?;
        let body = wire::SeedLogRequest {
            first: first.to_vec(),
            proof: proof.clone(),
            base: base.into(),
        };
        let request = http::cbor(self.http.post(url).timeout(http::TRANSFER_TIMEOUT), &body)?;
        self.authed("seed retained log", request).map(drop)
    }

    fn read_join(&self) -> Result<Option<JoinInfo>> {
        crate::server_log::run("read_join", || {
            match http::send("read join file", self.http.get(self.url("join")?)) {
                Ok(response) => {
                    let bytes = response.bytes().map_err(|e| Error::Http {
                        op: "read join file",
                        reason: e.without_url().to_string(),
                    })?;
                    Ok(Some(JoinInfo::from_cbor(&bytes)?))
                }
                Err(Error::Server { status: 404, .. }) => Ok(None),
                Err(e) => Err(e),
            }
        })
    }

    fn write_join(&self, join: &JoinInfo) -> Result<()> {
        crate::server_log::run("write_join", || {
            match self.put_join("publish join file", join) {
                Err(Error::Server {
                    code: Some(wire::ErrorCode::JoinConflict),
                    ..
                }) => Err(Error::JoinExists),
                other => other,
            }
        })
    }

    fn replace_join(&self, join: &JoinInfo) -> Result<()> {
        crate::server_log::run("replace_join", || self.put_join("replace join file", join))
    }

    fn devices(&self) -> Result<Vec<DeviceId>> {
        crate::server_log::run("devices", || {
            let url = self.url("heads")?;
            let heads: Heads = http::decode(
                "list devices",
                self.authed("list devices", self.http.get(url))?,
            )?;
            Ok(heads.devices.into_iter().map(|d| d.device_id).collect())
        })
    }

    fn push(
        &self,
        device: DeviceId,
        _auth: &dyn Authority,
        expected: &Cursor,
        frames: &[Vec<u8>],
    ) -> Result<()> {
        crate::server_log::run("push", || {
            let url = self.url(&format!("devices/{device}/log"))?;
            let request = PushRequest {
                expected: (*expected).into(),
                frames: frames.concat(),
            };
            let post = http::cbor(
                self.http.post(url).timeout(http::TRANSFER_TIMEOUT),
                &request,
            )?;
            match self.authed("push own log", post) {
                Err(Error::ServerDiverged(head)) => Err(Error::Diverged {
                    on_disk: head.seq,
                    expected: expected.seq,
                }),
                response => {
                    let ack = http::decode("push own log", response?)?;
                    accepted_head(ack, *expected, frames).map(drop)
                }
            }
        })
    }

    fn forward(
        &self,
        author: &DeviceCert,
        _: &dyn Authority,
        expected: &Cursor,
        frames: &[Vec<u8>],
    ) -> Result<()> {
        crate::server_log::run("mirror", || {
            self.mirror(author, *expected, frames).map(drop)
        })
    }

    fn read(
        &self,
        device: DeviceId,
        auth: &dyn Authority,
        known: Option<&Cursor>,
    ) -> Result<LogRead> {
        crate::server_log::run("read", || {
            let known = known.copied().unwrap_or(Cursor::START);
            let mut out = LogRead {
                cert: None,
                first: None,
                base: None,
                frames: Vec::new(),
                raw: Vec::new(),
                cursor: known,
                incomplete_tail: false,
            };
            loop {
                let chunk = self.chunk(device, out.cursor.seq)?;
                if let Some(base) = chunk.base {
                    let base = Cursor::from(base);
                    if out.cursor.seq < base.seq {
                        return Err(rs_pass_sync_proto::Error::Pruned(base).into());
                    }
                    if out.cursor.seq == base.seq && out.cursor != base {
                        return Err(rs_pass_sync_proto::Error::Fork.into());
                    }
                    out.base = Some(base);
                }
                let head = Cursor::from(chunk.head);
                if head.seq < known.seq {
                    return Err(rs_pass_sync_proto::Error::Rollback.into());
                }
                if head.seq == out.cursor.seq {
                    if head.hash != out.cursor.hash {
                        return Err(rs_pass_sync_proto::Error::Fork.into());
                    }
                    if out.cert.is_none() && !chunk.first.is_empty() {
                        let first = continue_log(
                            &chunk.first,
                            &[],
                            auth,
                            self.vault_id,
                            device,
                            &out.cursor,
                        )?;
                        out.cert = first.cert;
                        out.first = first.first;
                    }
                    return Ok(out);
                }
                let read = continue_log(
                    &chunk.first,
                    &chunk.frames,
                    auth,
                    self.vault_id,
                    device,
                    &out.cursor,
                )?;
                if read.frames.is_empty() || read.cursor.seq > head.seq {
                    return Err(Error::Server {
                        op: "read device log",
                        status: 200,
                        code: None,
                    });
                }
                out.cert = out.cert.or(read.cert);
                out.first = out.first.or(read.first);
                out.frames.extend(read.frames);
                out.raw.extend(read.raw);
                out.cursor = read.cursor;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn debug_omits_the_server_prefix() -> Result<()> {
        let transport =
            ServerTransport::open("http://127.0.0.1:1234/private-route", VaultId::new_random())?;
        assert!(!format!("{transport:?}").contains("private-route"));
        Ok(())
    }

    use std::io::{BufRead as _, BufReader, Write as _};
    use std::net::TcpListener;

    use rs_pass_model::ItemId;
    use rs_pass_sync_proto::server::AuditEntry;

    use super::*;

    /// Serves one request with `body`; returns its request line and `authorization` header.
    fn serve_once(
        listener: TcpListener,
        body: Vec<u8>,
    ) -> std::thread::JoinHandle<std::io::Result<(String, String)>> {
        serve_response(listener, 200, body)
    }

    fn serve_response(
        listener: TcpListener,
        status: u16,
        body: Vec<u8>,
    ) -> std::thread::JoinHandle<std::io::Result<(String, String)>> {
        std::thread::spawn(move || {
            let (stream, _) = listener.accept()?;
            let mut reader = BufReader::new(stream.try_clone()?);
            let (mut request_line, mut auth, mut line) =
                (String::new(), String::new(), String::new());
            reader.read_line(&mut request_line)?;
            while reader.read_line(&mut line)? > 2 {
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("authorization:") {
                    auth = value.trim().to_owned();
                }
                line.clear();
            }
            let head = format!(
                "HTTP/1.1 {status} Response\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                wire::CONTENT_TYPE,
                body.len()
            );
            let mut stream = stream;
            stream.write_all(head.as_bytes())?;
            stream.write_all(&body)?;
            Ok((request_line.trim_end().to_owned(), auth))
        })
    }

    #[test]
    fn usage_requires_session_and_reads_server_values()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let usage = VaultUsage {
            stored_bytes: u64::MAX,
            quota_bytes: 0,
            device_count: 3,
            device_limit: 2,
        };
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let server = serve_once(listener, wire::encode(&usage)?);
        let vault = VaultId::new_random();
        let mut transport = ServerTransport::open(&format!("http://{addr}"), vault)?;
        assert!(matches!(transport.usage(), Err(Error::Unauthorized)));
        transport.token = Some(Zeroizing::new("dG9rZW4".to_owned()));
        assert_eq!(transport.usage()?, Some(usage));
        let (request, auth) = server.join().map_err(|_| "server thread")??;
        assert_eq!(request, format!("GET /v1/vaults/{vault}/usage HTTP/1.1"));
        assert_eq!(auth, "bearer dg9rzw4");
        Ok(())
    }

    #[test]
    fn usage_is_unavailable_only_for_unsupported_endpoint_statuses()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        for status in [404, 405, 501, 401, 403, 429, 500, 507] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;
            // Old servers and proxies may return text or HTML instead of CBOR errors.
            let server = serve_response(listener, status, b"unsupported or refused".to_vec());
            let mut transport =
                ServerTransport::open(&format!("http://{addr}"), VaultId::new_random())?;
            transport.token = Some(Zeroizing::new("dG9rZW4".to_owned()));
            let usage = transport.usage();
            server.join().map_err(|_| "server thread")??;
            match status {
                404 | 405 | 501 => assert!(matches!(usage, Ok(None)), "{usage:?}"),
                401 => assert!(matches!(usage, Err(Error::Unauthorized)), "{usage:?}"),
                _ => assert!(
                    matches!(usage, Err(Error::Server { status: actual, .. }) if actual == status),
                    "{usage:?}"
                ),
            }
        }
        Ok(())
    }

    #[test]
    fn usage_preserves_revocation_malformed_response_and_network_errors()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let revoked = wire::encode(&wire::ErrorBody {
            code: wire::ErrorCode::Revoked,
            head: None,
        })?;
        for (status, body) in [(403, revoked), (200, b"private response body".to_vec())] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let addr = listener.local_addr()?;
            let server = serve_response(listener, status, body);
            let mut transport =
                ServerTransport::open(&format!("http://{addr}"), VaultId::new_random())?;
            transport.token = Some(Zeroizing::new("dG9rZW4".to_owned()));
            let error = transport.usage().expect_err("usage must fail");
            server.join().map_err(|_| "server thread")??;
            if status == 403 {
                assert!(matches!(error, Error::Revoked));
            } else {
                assert!(matches!(error, Error::Proto(_)));
                assert!(!error.to_string().contains("private response body"));
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        drop(listener);
        let mut transport =
            ServerTransport::open(&format!("http://{addr}"), VaultId::new_random())?;
        transport.token = Some(Zeroizing::new("dG9rZW4".to_owned()));
        let error = transport.usage().expect_err("unreachable server");
        assert!(matches!(error, Error::Http { .. }));
        assert!(!error.to_string().contains(&addr.to_string()));
        assert!(!error.to_string().contains("dG9rZW4"));
        Ok(())
    }

    #[test]
    fn audit_sends_session_and_decodes_page() -> std::result::Result<(), Box<dyn std::error::Error>>
    {
        let page = AuditPage {
            entries: vec![AuditEntry {
                at_ms: 7,
                device_id: DeviceId::new_random(),
                user_id: Some([1; 16]),
                ip: "192.0.2.1".to_owned(),
                log_device: DeviceId::new_random(),
                after: 0,
                until: 3,
                items: vec![ItemId::new_random()],
            }],
        };
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let server = serve_once(listener, wire::encode(&page)?);
        let vault = VaultId::new_random();
        let mut transport = ServerTransport::open(&format!("http://{addr}"), vault)?;
        assert!(matches!(transport.audit(0, 10), Err(Error::Unauthorized)));
        transport.token = Some(Zeroizing::new("dG9rZW4".to_owned()));
        assert_eq!(transport.audit(5, 10)?, page);
        let (request, auth) = server.join().map_err(|_| "server thread")??;
        assert_eq!(
            request,
            format!("GET /v1/vaults/{vault}/audit?after=5&limit=10 HTTP/1.1")
        );
        assert_eq!(auth, "bearer dg9rzw4");
        Ok(())
    }

    #[test]
    fn stalled_tls_handshake_is_bounded_by_connect_timeout()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        use std::time::{Duration, Instant};

        // The loopback listen queue completes TCP but nobody answers the TLS ClientHello.
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let url = format!("https://{}", listener.local_addr()?);
        let timeout = Duration::from_millis(300);
        let transport = ServerTransport::open_with(&url, VaultId::new_random(), |client| {
            client.connect_timeout(timeout)
        })?;
        let started = Instant::now();
        let read = transport.read_join();
        let elapsed = started.elapsed();
        assert!(matches!(read, Err(Error::Http { .. })), "{read:?}");
        assert!(
            (timeout / 2..Duration::from_secs(2)).contains(&elapsed),
            "{elapsed:?}"
        );
        Ok(())
    }

    /// Marks the child run of [`loopback_server_is_reached_past_a_configured_proxy`].
    const PROXY_CHILD: &str = "RS_PASS_TEST_PROXY_CHILD";

    /// The proxy variables are set only in a child process running this test again, so no
    /// other test sees them.
    #[test]
    fn loopback_server_is_reached_past_a_configured_proxy()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        if std::env::var_os(PROXY_CHILD).is_none() {
            // A port nobody listens on: a request sent to this proxy fails.
            let dead = format!("http://{}", TcpListener::bind("127.0.0.1:0")?.local_addr()?);
            let child = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "server::tests::loopback_server_is_reached_past_a_configured_proxy",
                ])
                .env(PROXY_CHILD, "1")
                .envs(["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"].map(|v| (v, &dead)))
                .env_remove("NO_PROXY")
                .env_remove("no_proxy")
                .output()?;
            assert!(
                child.status.success(),
                "{}",
                String::from_utf8_lossy(&child.stdout)
            );
            return Ok(());
        }
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let server = serve_once(listener, Vec::new());
        let mut transport =
            ServerTransport::open(&format!("http://{addr}"), VaultId::new_random())?;
        transport.token = Some(Zeroizing::new("dG9rZW4".to_owned()));
        transport.delete_vault()?;
        let (request, _) = server.join().map_err(|_| "server thread")??;
        assert!(request.starts_with("DELETE /v1/vaults/"), "{request}");
        Ok(())
    }
}
