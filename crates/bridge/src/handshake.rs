//! Socket handshake: host and desktop each prove they can read the key file.

use std::io::{Read, Write};

use base64ct::{Base64, Encoding};
use serde::{Deserialize, Serialize};

use crate::{BridgeKey, Error, PROTOCOL_VERSION, Result, read_frame, write_frame};

/// Handshake frames, before any request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Handshake {
    /// Server → host: base64 of 32 random bytes.
    Challenge {
        nonce: String,
    },
    /// Host → server: base64 `proof` of the challenge under the key, and the host's own
    /// base64 `nonce` (32 random bytes) for the server's proof.
    Hello {
        version: u32,
        origin: String,
        browser: Browser,
        nonce: String,
        proof: String,
    },
    /// Server → host: base64 [`BridgeKey::desktop_proof`] of both nonces.
    Ready {
        proof: String,
    },
    Rejected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Browser {
    Chrome,
    Firefox,
    /// Safari Web Extension: its app extension starts the host once per message.
    Safari,
    /// Not a browser: `rs-pass mcp` for an AI agent; `origin` is the agent's own name. Never
    /// paired; only the `agent_*` methods and `status`.
    Agent,
}

/// Authenticated host: extension origin as reported by the browser (agent name for
/// [`Browser::Agent`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub origin: String,
    pub browser: Browser,
}

/// Server side. Sends `rejected` before failing on a bad version or proof.
///
/// # Errors
/// I/O, malformed or unexpected frames, unsupported version, wrong proof.
pub fn accept_handshake(stream: &mut (impl Read + Write), key: &BridgeKey) -> Result<Peer> {
    tracing::debug!(side = "desktop", "bridge handshake started");
    accept(stream, key)
        .inspect(|peer| {
            tracing::debug!(side = "desktop", browser = ?peer.browser, "bridge handshake accepted");
        })
        .inspect_err(|error| crate::connection_log::failed("accept_handshake", error))
}

fn accept(stream: &mut (impl Read + Write), key: &BridgeKey) -> Result<Peer> {
    let challenge = random_nonce()?;
    send(
        stream,
        &Handshake::Challenge {
            nonce: Base64::encode_string(&challenge),
        },
    )?;
    let Handshake::Hello {
        version,
        origin,
        browser,
        nonce,
        proof,
    } = receive(stream)?
    else {
        return reject(stream, Error::UnexpectedHandshake);
    };
    if version != PROTOCOL_VERSION {
        return reject(stream, Error::UnsupportedVersion(version));
    }
    let Some(host_nonce) = decode_nonce(&nonce) else {
        return reject(stream, Error::UnexpectedHandshake);
    };
    let proof = Base64::decode_vec(&proof).unwrap_or_default();
    if !key.verify(&challenge, &proof) {
        return reject(stream, Error::BadProof);
    }
    send(
        stream,
        &Handshake::Ready {
            proof: Base64::encode_string(&key.desktop_proof(&challenge, &host_nonce)),
        },
    )?;
    Ok(Peer { origin, browser })
}

/// Host side. Fails unless the server proves it holds the key too.
///
/// # Errors
/// I/O, malformed or unexpected frames, rejection by the server, wrong server proof.
pub fn client_handshake(
    stream: &mut (impl Read + Write),
    key: &BridgeKey,
    origin: &str,
    browser: Browser,
) -> Result<()> {
    tracing::debug!(side = "host", "bridge handshake started");
    client(stream, key, origin, browser)
        .inspect(|()| {
            tracing::debug!(side = "host", ?browser, "bridge handshake accepted");
        })
        .inspect_err(|error| crate::connection_log::failed("client_handshake", error))
}

fn client(
    stream: &mut (impl Read + Write),
    key: &BridgeKey,
    origin: &str,
    browser: Browser,
) -> Result<()> {
    let Handshake::Challenge { nonce } = receive(stream)? else {
        return Err(Error::UnexpectedHandshake);
    };
    let challenge = decode_nonce(&nonce).ok_or(Error::UnexpectedHandshake)?;
    let host_nonce = random_nonce()?;
    send(
        stream,
        &Handshake::Hello {
            version: PROTOCOL_VERSION,
            origin: origin.to_owned(),
            browser,
            nonce: Base64::encode_string(&host_nonce),
            proof: Base64::encode_string(&key.proof(&challenge)),
        },
    )?;
    match receive(stream)? {
        Handshake::Ready { proof } => {
            let proof = Base64::decode_vec(&proof).unwrap_or_default();
            if key.verify_desktop(&challenge, &host_nonce, &proof) {
                Ok(())
            } else {
                Err(Error::BadProof)
            }
        }
        Handshake::Rejected => Err(Error::Rejected),
        Handshake::Challenge { .. } | Handshake::Hello { .. } => Err(Error::UnexpectedHandshake),
    }
}

fn random_nonce() -> Result<[u8; 32]> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|_| Error::Rng)?;
    Ok(nonce)
}

fn decode_nonce(text: &str) -> Option<[u8; 32]> {
    Base64::decode_vec(text).ok()?.try_into().ok()
}

fn send(w: &mut impl Write, msg: &Handshake) -> Result<()> {
    write_frame(w, &serde_json::to_vec(msg)?)
}

fn receive(r: &mut impl Read) -> Result<Handshake> {
    let frame = read_frame(r)?.ok_or(Error::Truncated)?;
    Ok(serde_json::from_slice(&frame)?)
}

fn reject<T>(w: &mut impl Write, err: Error) -> Result<T> {
    // Best effort: the peer may already be gone.
    let _ = send(w, &Handshake::Rejected);
    Err(err)
}

#[cfg(test)]
mod tests {
    use std::io::{self, PipeReader, PipeWriter};
    use std::thread;

    use serde_json::json;

    use super::*;

    /// One end of an in-memory full-duplex connection.
    struct End {
        rx: PipeReader,
        tx: PipeWriter,
    }

    impl Read for End {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.rx.read(buf)
        }
    }

    impl Write for End {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.tx.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.tx.flush()
        }
    }

    fn duplex() -> io::Result<(End, End)> {
        let (a_rx, b_tx) = io::pipe()?;
        let (b_rx, a_tx) = io::pipe()?;
        Ok((End { rx: a_rx, tx: a_tx }, End { rx: b_rx, tx: b_tx }))
    }

    fn run(
        server_key: [u8; 32],
        host: impl FnOnce(&mut End) -> Result<()> + Send + 'static,
    ) -> io::Result<(Result<Peer>, Result<()>)> {
        let (mut server, mut client) = duplex()?;
        let host = thread::spawn(move || host(&mut client));
        let peer = accept_handshake(&mut server, &BridgeKey::from_bytes(server_key));
        drop(server);
        Ok((peer, host.join().expect("host thread")))
    }

    #[test]
    fn handshake_with_same_key_yields_peer() -> io::Result<()> {
        let (peer, host) = run([3; 32], |s| {
            client_handshake(
                s,
                &BridgeKey::from_bytes([3; 32]),
                "chrome-extension://x/",
                Browser::Chrome,
            )
        })?;
        assert!(host.is_ok());
        let peer = peer.expect("accepted");
        assert_eq!(
            peer,
            Peer {
                origin: "chrome-extension://x/".into(),
                browser: Browser::Chrome
            }
        );
        Ok(())
    }

    #[test]
    fn wrong_key_is_rejected_on_both_sides() -> io::Result<()> {
        let (peer, host) = run([3; 32], |s| {
            client_handshake(s, &BridgeKey::from_bytes([4; 32]), "o", Browser::Firefox)
        })?;
        assert!(matches!(peer, Err(Error::BadProof)));
        assert!(matches!(host, Err(Error::Rejected)));
        Ok(())
    }

    #[test]
    fn wrong_version_is_rejected() -> io::Result<()> {
        let (peer, host) = run([3; 32], |s| {
            let Handshake::Challenge { nonce } = receive(s)? else {
                return Err(Error::UnexpectedHandshake);
            };
            let nonce: [u8; 32] = Base64::decode_vec(&nonce)
                .unwrap_or_default()
                .try_into()
                .unwrap_or([0; 32]);
            let proof = Base64::encode_string(&BridgeKey::from_bytes([3; 32]).proof(&nonce));
            send(
                s,
                &Handshake::Hello {
                    version: PROTOCOL_VERSION + 1,
                    origin: "o".into(),
                    browser: Browser::Chrome,
                    nonce: Base64::encode_string(&[0; 32]),
                    proof,
                },
            )?;
            match receive(s)? {
                Handshake::Rejected => Err(Error::Rejected),
                _ => Ok(()),
            }
        })?;
        assert!(matches!(peer, Err(Error::UnsupportedVersion(v)) if v == PROTOCOL_VERSION + 1));
        assert!(matches!(host, Err(Error::Rejected)));
        Ok(())
    }

    /// Another OS user holding the pipe name first must not pass for the desktop.
    #[test]
    fn host_refuses_a_server_without_the_key() -> io::Result<()> {
        let (mut squatter, mut host) = duplex()?;
        let client = thread::spawn(move || {
            client_handshake(
                &mut host,
                &BridgeKey::from_bytes([3; 32]),
                "o",
                Browser::Chrome,
            )
        });
        send(
            &mut squatter,
            &Handshake::Challenge {
                nonce: Base64::encode_string(&[1; 32]),
            },
        )
        .expect("challenge");
        assert!(matches!(
            receive(&mut squatter),
            Ok(Handshake::Hello { .. })
        ));
        let forged = BridgeKey::from_bytes([4; 32]).desktop_proof(&[1; 32], &[0; 32]);
        send(
            &mut squatter,
            &Handshake::Ready {
                proof: Base64::encode_string(&forged),
            },
        )
        .expect("ready");
        assert!(matches!(
            client.join().expect("host thread"),
            Err(Error::BadProof)
        ));
        Ok(())
    }

    #[test]
    fn request_instead_of_hello_is_rejected() -> io::Result<()> {
        let (peer, _) = run([3; 32], |s| {
            receive(s)?;
            write_frame(s, br#"{"id":1,"method":"status"}"#)
        })?;
        assert!(matches!(peer, Err(Error::Json(_))));
        Ok(())
    }

    #[test]
    fn handshake_json_shapes() -> serde_json::Result<()> {
        let hello = Handshake::Hello {
            version: 1,
            origin: "chrome-extension://id/".into(),
            browser: Browser::Chrome,
            nonce: "AQ==".into(),
            proof: "cA==".into(),
        };
        assert_eq!(
            serde_json::to_value(&hello)?,
            json!({"type":"hello","version":1,"origin":"chrome-extension://id/","browser":"chrome","nonce":"AQ==","proof":"cA=="})
        );
        assert_eq!(
            serde_json::to_value(Handshake::Challenge {
                nonce: "AA==".into()
            })?,
            json!({"type":"challenge","nonce":"AA=="})
        );
        assert_eq!(
            serde_json::to_value(Handshake::Ready {
                proof: "cQ==".into()
            })?,
            json!({"type":"ready","proof":"cQ=="})
        );
        assert_eq!(
            serde_json::to_value(Handshake::Rejected)?,
            json!({"type":"rejected"})
        );
        Ok(())
    }
}
