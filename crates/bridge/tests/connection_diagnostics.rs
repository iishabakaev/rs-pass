#![cfg(all(unix, feature = "socket"))]

use std::io::{self, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use rs_pass_bridge::{
    BridgeKey, Browser, Error, Handshake, MAX_FRAME, PROTOCOL_VERSION, Result, Stream,
    client_handshake, connect, key_path, listen, read_frame, write_frame,
};
use tracing::Dispatch;

const KEY: &[u8; 32] = b"private-bridge-key-0123456789abc";
const ORIGIN: &str = "chrome-extension://private-diagnostic-origin/";
const PAYLOAD: &[u8] = br#"{"token":"private-pairing-token","password":"private-response-secret"}"#;
const TIMEOUT: Duration = Duration::from_secs(3);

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
                .with_env_filter("off,rs_pass_bridge=trace")
                .with_ansi(false)
                .without_time()
                .with_writer(move || writer.clone())
                .finish(),
        )
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("log buffer").clone()).expect("utf-8 log")
    }
}

fn fixture() -> io::Result<(tempfile::TempDir, PathBuf)> {
    let tmp = tempfile::Builder::new()
        .prefix("rsp-bridge-log-")
        .tempdir_in("/tmp")?;
    let data = tmp.path().join("private-data");
    std::fs::create_dir(&data)?;
    std::fs::write(key_path(&data), KEY)?;
    Ok((tmp, data))
}

fn key(data: &Path) -> Result<BridgeKey> {
    BridgeKey::load(&key_path(data))
}

fn assert_private(text: &str, data: &Path) {
    for private in [
        ORIGIN,
        "private-agent-name",
        "private-pairing-token",
        "private-response-secret",
        "private-invalid-handshake",
        "private-nonce-or-proof",
        &Base64::encode_string(b"private-nonce-or-proof"),
        &Base64::encode_string(&[9; 32]),
        &Base64::encode_string(&[2; 32]),
        std::str::from_utf8(KEY).expect("ASCII key"),
        &Base64::encode_string(KEY),
        &format!("{KEY:?}"),
        &data.display().to_string(),
    ] {
        assert!(
            !text.contains(private),
            "diagnostic leaked a protected fixture"
        );
    }
}

struct Recorded {
    stream: Stream,
    received: Vec<u8>,
    sent: Vec<u8>,
}

impl Read for Recorded {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let read = self.stream.read(bytes)?;
        self.received.extend_from_slice(&bytes[..read]);
        Ok(read)
    }
}

impl Write for Recorded {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.stream.write(bytes)?;
        self.sent.extend_from_slice(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn assert_handshake_private(text: &str, wire: &[u8]) -> Result<()> {
    let mut wire = Cursor::new(wire);
    while let Some(frame) = read_frame(&mut wire)? {
        let Ok(handshake) = serde_json::from_slice::<Handshake>(&frame) else {
            continue;
        };
        let protected = match handshake {
            Handshake::Challenge { nonce } => vec![nonce],
            Handshake::Hello { nonce, proof, .. } => vec![nonce, proof],
            Handshake::Ready { proof } => vec![proof],
            Handshake::Rejected => vec![],
        };
        for value in protected {
            assert!(!text.contains(&value), "diagnostic leaked handshake data");
            let bytes = Base64::decode_vec(&value).expect("valid handshake base64");
            assert!(!text.contains(&format!("{bytes:?}")));
        }
    }
    Ok(())
}

#[test]
fn authenticated_connections_relay_without_logging_peer_or_frame_contents() -> Result<()> {
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    tracing::dispatcher::with_default(&dispatch, || -> Result<()> {
        for browser in [
            Browser::Chrome,
            Browser::Firefox,
            Browser::Safari,
            Browser::Agent,
        ] {
            let (_tmp, data) = fixture()?;
            let listener = listen(&data)?;
            let server_key = key(&data)?;
            let server_dispatch = dispatch.clone();
            let server = thread::spawn(move || {
                tracing::dispatcher::with_default(&server_dispatch, || -> Result<()> {
                    let mut stream = listener.accept()?;
                    let peer = stream.authenticate(&server_key, TIMEOUT)?;
                    assert_eq!(peer.browser, browser);
                    assert_eq!(
                        peer.origin,
                        if browser == Browser::Agent {
                            "private-agent-name"
                        } else {
                            ORIGIN
                        }
                    );
                    assert_eq!(read_frame(&mut stream)?.as_deref(), Some(PAYLOAD));
                    write_frame(&mut stream, PAYLOAD)
                })
            });
            let stream = connect(&data)?;
            stream.set_recv_timeout(Some(TIMEOUT))?;
            let mut recorded = Recorded {
                stream,
                received: vec![],
                sent: vec![],
            };
            let origin = if browser == Browser::Agent {
                "private-agent-name"
            } else {
                ORIGIN
            };
            client_handshake(&mut recorded, &key(&data)?, origin, browser)?;
            write_frame(&mut recorded, PAYLOAD)?;
            assert_eq!(read_frame(&mut recorded)?.as_deref(), Some(PAYLOAD));
            server.join().expect("server thread")?;
            let text = capture.text();
            assert_handshake_private(&text, &recorded.received)?;
            assert_handshake_private(&text, &recorded.sent)?;
            drop(recorded);
            assert_private(&capture.text(), &data);
        }
        Ok(())
    })?;
    let text = capture.text();
    for message in [
        "bridge listener ready",
        "bridge connection opened",
        "bridge connection accepted",
        "bridge connection closed",
        "bridge handshake started",
        "bridge handshake accepted",
        "side=\"desktop\"",
        "side=\"host\"",
        "browser=Chrome",
        "browser=Firefox",
        "browser=Safari",
        "browser=Agent",
    ] {
        assert!(text.contains(message), "missing {message}: {text}");
    }
    assert!(!text.contains("WARN"), "{text}");
    assert_eq!(
        text.matches("bridge handshake accepted").count(),
        8,
        "{text}"
    );
    assert_eq!(
        text.matches("bridge connection closed").count(),
        8,
        "{text}"
    );
    Ok(())
}

#[derive(Clone, Copy)]
enum Refusal {
    Json,
    Version,
    Proof,
    Unexpected,
    Oversized,
    Truncated,
    Timeout,
}

fn refused(capture: &Capture, refusal: Refusal) -> Result<(Error, PathBuf)> {
    let (_tmp, data) = fixture()?;
    let listener = listen(&data)?;
    let server_key = key(&data)?;
    let dispatch = capture.dispatch();
    let server = thread::spawn(move || {
        tracing::dispatcher::with_default(&dispatch, || -> Result<Error> {
            let mut stream = listener.accept()?;
            let timeout = if matches!(refusal, Refusal::Timeout) {
                Duration::from_millis(40)
            } else {
                TIMEOUT
            };
            Ok(stream.authenticate(&server_key, timeout).unwrap_err())
        })
    });
    let mut stream = connect(&data)?;
    stream.set_recv_timeout(Some(TIMEOUT))?;
    assert!(read_frame(&mut stream)?.is_some());
    match refusal {
        Refusal::Json => write_frame(&mut stream, br#"{"type":"private-invalid-handshake"}"#)?,
        Refusal::Version | Refusal::Proof => {
            let hello = Handshake::Hello {
                version: if matches!(refusal, Refusal::Version) {
                    u32::MAX
                } else {
                    PROTOCOL_VERSION
                },
                origin: ORIGIN.into(),
                browser: Browser::Chrome,
                nonce: Base64::encode_string(&[9; 32]),
                proof: Base64::encode_string(b"private-nonce-or-proof"),
            };
            write_frame(&mut stream, &serde_json::to_vec(&hello)?)?;
            let reply = read_frame(&mut stream)?.expect("rejection");
            assert_eq!(
                serde_json::from_slice::<Handshake>(&reply)?,
                Handshake::Rejected
            );
        }
        Refusal::Unexpected => write_frame(
            &mut stream,
            &serde_json::to_vec(&Handshake::Ready {
                proof: "private-nonce-or-proof".into(),
            })?,
        )?,
        Refusal::Oversized => stream.write_all(
            &u32::try_from(MAX_FRAME + 1)
                .expect("frame size")
                .to_le_bytes(),
        )?,
        Refusal::Truncated => stream.write_all(&[5, 0])?,
        Refusal::Timeout => {}
    }
    if matches!(refusal, Refusal::Timeout) {
        let error = server.join().expect("server thread")?;
        drop(stream);
        return Ok((error, data));
    }
    drop(stream);
    Ok((server.join().expect("server thread")?, data))
}

#[test]
fn rejected_and_silent_hosts_log_fixed_causes_without_handshake_data() -> Result<()> {
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || -> Result<()> {
        for (refusal, cause) in [
            (Refusal::Json, "json"),
            (Refusal::Version, "unsupported_version"),
            (Refusal::Proof, "bad_proof"),
            (Refusal::Unexpected, "unexpected_handshake"),
            (Refusal::Oversized, "frame_too_large"),
            (Refusal::Truncated, "truncated"),
            (Refusal::Timeout, "timeout"),
        ] {
            let (error, data) = refused(&capture, refusal)?;
            match refusal {
                Refusal::Json => assert!(matches!(error, Error::Json(_))),
                Refusal::Version => assert!(matches!(error, Error::UnsupportedVersion(u32::MAX))),
                Refusal::Proof => assert!(matches!(error, Error::BadProof)),
                Refusal::Unexpected => assert!(matches!(error, Error::UnexpectedHandshake)),
                Refusal::Oversized => assert!(matches!(error, Error::FrameTooLarge(_))),
                Refusal::Truncated => assert!(matches!(error, Error::Truncated)),
                Refusal::Timeout => assert!(
                    matches!(error, Error::Io(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut))
                ),
            }
            let text = capture.text();
            assert!(
                text.lines().any(|line| line.contains("WARN")
                    && line.contains("operation=\"accept_handshake\"")
                    && line.contains(&format!("cause=\"{cause}\""))),
                "{text}"
            );
            assert_private(&text, &data);
        }
        Ok(())
    })?;
    let text = capture.text();
    assert!(
        !text.contains("4294967295"),
        "untrusted version entered logs"
    );
    assert!(!text.contains("bridge handshake accepted"), "{text}");
    Ok(())
}

#[test]
fn unavailable_desktop_and_forged_server_keep_safe_connection_diagnostics() -> Result<()> {
    let capture = Capture::default();
    tracing::dispatcher::with_default(&capture.dispatch(), || -> Result<()> {
        let (_tmp, data) = fixture()?;
        assert!(connect(&data).is_err());
        let text = capture.text();
        assert!(text.contains("bridge connection unavailable"), "{text}");
        assert!(text.contains("operation=\"connect\""), "{text}");
        assert!(
            text.contains("cause=\"not_found\"") || text.contains("cause=\"connection_refused\""),
            "{text}"
        );
        assert!(!text.contains("WARN"), "desktop absence is normal: {text}");
        assert_private(&text, &data);

        let listener = listen(&data)?;
        assert!(matches!(listen(&data), Err(Error::Io(e)) if e.kind() == io::ErrorKind::AddrInUse));
        // The duplicate-listener probe opens a connection, then closes it.
        drop(listener.accept()?);
        let dispatch = capture.dispatch();
        let server = thread::spawn(move || {
            tracing::dispatcher::with_default(&dispatch, || -> Result<Vec<u8>> {
                let mut stream = listener.accept()?;
                stream.set_recv_timeout(Some(TIMEOUT))?;
                write_frame(
                    &mut stream,
                    &serde_json::to_vec(&Handshake::Challenge {
                        nonce: Base64::encode_string(&[2; 32]),
                    })?,
                )?;
                let hello = read_frame(&mut stream)?.expect("host hello");
                assert!(matches!(
                    serde_json::from_slice::<Handshake>(&hello)?,
                    Handshake::Hello { .. }
                ));
                write_frame(
                    &mut stream,
                    &serde_json::to_vec(&Handshake::Ready {
                        proof: Base64::encode_string(b"private-nonce-or-proof"),
                    })?,
                )?;
                let mut frame = vec![];
                write_frame(&mut frame, &hello)?;
                Ok(frame)
            })
        });
        let mut stream = connect(&data)?;
        stream.set_recv_timeout(Some(TIMEOUT))?;
        assert!(matches!(
            client_handshake(&mut stream, &key(&data)?, ORIGIN, Browser::Chrome),
            Err(Error::BadProof)
        ));
        let hello = server.join().expect("server thread")?;
        drop(stream);
        let text = capture.text();
        assert!(
            text.lines().any(|line| line.contains("WARN")
                && line.contains("operation=\"listen\"")
                && line.contains("cause=\"address_in_use\"")),
            "{text}"
        );
        assert!(
            text.lines().any(|line| line.contains("WARN")
                && line.contains("operation=\"client_handshake\"")
                && line.contains("cause=\"bad_proof\"")),
            "{text}"
        );
        assert!(!text.contains("bridge handshake accepted"), "{text}");
        assert_private(&text, &data);
        assert_handshake_private(&text, &hello)
    })
}
