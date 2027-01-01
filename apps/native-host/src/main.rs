//! Native messaging host launched by the browser: relays extension frames to the desktop
//! bridge (`docs/tech/browser-extension.md`). No vault access, never logs message contents.

mod relay;
mod safari;

use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use rs_pass_bridge::{BridgeKey, Browser, Error, Stream, client_handshake, connect, key_path};
use rs_pass_diagnostics::{Cause, Code, Component, Step, logs};

use crate::relay::Link;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const SAFARI_REPLY_TIMEOUT: Duration = Duration::from_secs(130);

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(cause) => {
            tracing::error!(code = %host_code(Step::Connect, cause), "host operation failed");
            ExitCode::FAILURE
        }
    }
}

/// Logs: `<data dir>/logs/rs-pass-host.<date>.log`, else stderr (`docs/tech/diagnostics.md`).
fn run() -> Result<(), Cause> {
    let Some(data_dir) = rs_pass_location::default_data_dir() else {
        logs::init_stderr();
        return Err(Cause::new("DATADIR"));
    };
    if logs::init_files(&logs::dir(&data_dir), "rs-pass-host").is_err() {
        let code = host_code(Step::Debug, Cause::named("LOG", "FILE"));
        tracing::warn!(%code, "host logging setup failed");
    }
    let (origin, browser) = caller(std::env::args().skip(1)).map_err(|_| Cause::new("CALLER"))?;
    tracing::debug!(?browser, "started");
    let open = || open(&data_dir, &origin, browser);
    let result = if browser == Browser::Safari {
        safari::one_request(io::stdin().lock(), io::stdout(), open)
    } else {
        relay::relay(io::stdin().lock(), io::stdout(), open)
    };
    result.map_err(|error| {
        error
            .downcast_ref()
            .map_or(Cause::new("RELAY"), bridge_cause)
    })
}

fn host_code(step: Step, cause: Cause) -> Code {
    Code {
        component: Component::Host,
        step,
        cause,
    }
}

fn bridge_cause(error: &Error) -> Cause {
    let reason = match error {
        Error::Io(_) => "IO",
        Error::InvalidKey => "KEY",
        Error::Rng => "RNG",
        Error::FrameTooLarge(_) | Error::Truncated => "FRAME",
        Error::Json(_) => "JSON",
        Error::UnexpectedHandshake
        | Error::UnsupportedVersion(_)
        | Error::BadProof
        | Error::Rejected => "HANDSHAKE",
    };
    Cause::named("BRIDGE", reason)
}

/// Extension origin from the browser's arguments. Chrome-family: `chrome-extension://<id>/`
/// (extra `--parent-window=…` on Windows). Firefox: manifest path, then the extension id, which
/// is used as the origin (`moz-extension://` hosts are random per profile). Safari's app
/// extension passes `--safari`.
fn caller(mut args: impl Iterator<Item = String>) -> anyhow::Result<(String, Browser)> {
    let first = args.next().context("missing caller origin argument")?;
    if first == "--safari" {
        return Ok((safari::ORIGIN.to_owned(), Browser::Safari));
    }
    if first.starts_with("chrome-extension://") {
        return Ok((first, Browser::Chrome));
    }
    match args.next() {
        Some(id) if !id.is_empty() && !id.starts_with("--") => Ok((id, Browser::Firefox)),
        _ => bail!("unrecognized caller arguments"),
    }
}

/// Connects and authenticates; `None` while the desktop is not running or rejects us.
fn open(data_dir: &Path, origin: &str, browser: Browser) -> Option<Link> {
    let attempt = || -> rs_pass_bridge::Result<Stream> {
        let key = BridgeKey::load(&key_path(data_dir))?;
        let mut stream = connect(data_dir)?;
        stream.set_recv_timeout(Some(HANDSHAKE_TIMEOUT))?;
        client_handshake(&mut stream, &key, origin, browser)?;
        // Safari waits for one reply (a pairing dialog can take ~2 min); the others relay
        // events for as long as the browser keeps the port.
        let reply = (browser == Browser::Safari).then_some(SAFARI_REPLY_TIMEOUT);
        stream.set_recv_timeout(reply)?;
        Ok(stream)
    };
    match attempt() {
        Ok(stream) => {
            let stream = Arc::new(stream);
            Some(Link {
                reader: Box::new(Shared(Arc::clone(&stream))),
                writer: Box::new(Shared(stream)),
            })
        }
        Err(Error::Io(e))
            if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) =>
        {
            None
        }
        Err(e) => {
            tracing::warn!(
                code = %host_code(Step::Connect, bridge_cause(&e)),
                "desktop connection failed"
            );
            None
        }
    }
}

/// One socket shared by the relay's reader thread and writer.
struct Shared(Arc<Stream>);

impl Read for Shared {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(buf)
    }
}

impl Write for Shared {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self.0).write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        (&*self.0).flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> anyhow::Result<(String, Browser)> {
        caller(a.iter().map(|s| (*s).to_owned()))
    }

    #[test]
    fn chrome_origin_is_first_argument() -> anyhow::Result<()> {
        let origin = "chrome-extension://fcigchdmohjcocmmffjanhfknpfdfeib/";
        assert_eq!(args(&[origin])?, (origin.to_owned(), Browser::Chrome));
        assert_eq!(
            args(&[origin, "--parent-window=0"])?,
            (origin.to_owned(), Browser::Chrome)
        );
        Ok(())
    }

    #[test]
    fn firefox_origin_is_extension_id() -> anyhow::Result<()> {
        let parsed = args(&[
            "/home/u/.mozilla/native-messaging-hosts/dev.rs_pass.bridge.json",
            "rs-pass@rs-pass.dev",
        ])?;
        assert_eq!(parsed, ("rs-pass@rs-pass.dev".to_owned(), Browser::Firefox));
        Ok(())
    }

    #[test]
    fn safari_flag_gives_the_fixed_origin() -> anyhow::Result<()> {
        assert_eq!(
            args(&["--safari"])?,
            (safari::ORIGIN.to_owned(), Browser::Safari)
        );
        Ok(())
    }

    #[test]
    fn unknown_callers_are_refused() {
        assert!(args(&[]).is_err());
        assert!(args(&["/path/manifest.json"]).is_err());
        assert!(args(&["/path/manifest.json", "--flag"]).is_err());
    }
}
