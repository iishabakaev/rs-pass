//! Frame relay between browser stdio and the desktop socket.

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

use rs_pass_bridge::{
    ErrorCode, Request, Response, read_frame, read_native, write_frame, write_native,
};
use zeroize::Zeroizing;

/// Authenticated desktop connection, split for the two relay directions.
pub(crate) struct Link {
    pub reader: Box<dyn Read + Send>,
    pub writer: Box<dyn Write + Send>,
}

struct Desktop {
    writer: Box<dyn Write + Send>,
    alive: Arc<AtomicBool>,
}

type Stdout<W> = Arc<Mutex<W>>;

/// Relays until stdin closes. Without a desktop, answers each request with
/// `desktop_not_running` and retries `connect` on the next one.
pub(crate) fn relay<W: Write + Send + 'static>(
    mut stdin: impl Read,
    stdout: W,
    mut connect: impl FnMut() -> Option<Link>,
) -> anyhow::Result<()> {
    let stdout = Arc::new(Mutex::new(stdout));
    // Connect up front so desktop events reach the extension before its first request.
    let mut desktop = connect().map(|link| spawn(link, &stdout));
    while let Some(frame) = read_native(&mut stdin)? {
        let frame = Zeroizing::new(frame);
        if !desktop
            .as_ref()
            .is_some_and(|d| d.alive.load(Ordering::Acquire))
        {
            desktop = connect().map(|link| spawn(link, &stdout));
        }
        let sent = desktop
            .as_mut()
            .is_some_and(|d| write_frame(&mut d.writer, &frame).is_ok());
        if !sent {
            desktop = None;
            if let Some(id) = Request::peek_id(&frame) {
                let reply = serde_json::to_vec(&Response::error(id, ErrorCode::DesktopNotRunning))?;
                write_native(&mut *lock(&stdout), &reply)?;
            }
        }
    }
    Ok(())
}

/// Starts the desktop → browser direction; `alive` drops when the desktop goes away.
fn spawn<W: Write + Send + 'static>(link: Link, stdout: &Stdout<W>) -> Desktop {
    let alive = Arc::new(AtomicBool::new(true));
    let (mut reader, flag, stdout) = (link.reader, Arc::clone(&alive), Arc::clone(stdout));
    thread::spawn(move || {
        while let Ok(Some(frame)) = read_frame(&mut reader) {
            let frame = Zeroizing::new(frame);
            if write_native(&mut *lock(&stdout), &frame).is_err() {
                break;
            }
        }
        flag.store(false, Ordering::Release);
    });
    Desktop {
        writer: link.writer,
        alive,
    }
}

fn lock<W>(stdout: &Stdout<W>) -> std::sync::MutexGuard<'_, W> {
    stdout.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::io::{self, PipeReader, PipeWriter};
    use std::sync::mpsc;

    use serde_json::{Value, json};

    use super::*;

    /// Test side of the desktop socket.
    struct FakeDesktop {
        rx: PipeReader,
        tx: PipeWriter,
    }

    impl FakeDesktop {
        fn pair() -> io::Result<(Self, Link)> {
            let (rx, host_tx) = io::pipe()?;
            let (host_rx, tx) = io::pipe()?;
            Ok((
                Self { rx, tx },
                Link {
                    reader: Box::new(host_rx),
                    writer: Box::new(host_tx),
                },
            ))
        }

        fn recv(&mut self) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(read_frame(&mut self.rx)?)
        }

        fn send(&mut self, v: &Value) -> anyhow::Result<()> {
            Ok(write_frame(&mut self.tx, &serde_json::to_vec(v)?)?)
        }
    }

    /// Browser side: request writer and response reader, relay running on a thread.
    struct Browser {
        stdin: Option<PipeWriter>,
        stdout: PipeReader,
        done: thread::JoinHandle<anyhow::Result<()>>,
    }

    impl Browser {
        fn start(connect: impl FnMut() -> Option<Link> + Send + 'static) -> io::Result<Self> {
            let (stdin_rx, stdin) = io::pipe()?;
            let (stdout, stdout_tx) = io::pipe()?;
            let done = thread::spawn(move || relay(stdin_rx, stdout_tx, connect));
            Ok(Self {
                stdin: Some(stdin),
                stdout,
                done,
            })
        }

        fn send_raw(&mut self, json: &[u8]) -> anyhow::Result<()> {
            let stdin = self
                .stdin
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("closed"))?;
            Ok(write_native(stdin, json)?)
        }

        fn send(&mut self, v: &Value) -> anyhow::Result<()> {
            self.send_raw(&serde_json::to_vec(v)?)
        }

        fn recv(&mut self) -> anyhow::Result<Value> {
            let frame = read_native(&mut self.stdout)?.ok_or_else(|| anyhow::anyhow!("eof"))?;
            Ok(serde_json::from_slice(&frame)?)
        }

        fn close(mut self) -> anyhow::Result<()> {
            drop(self.stdin.take());
            self.done
                .join()
                .map_err(|_| anyhow::anyhow!("relay panicked"))?
        }
    }

    fn not_running(id: u64) -> Value {
        json!({"id": id, "error": {"code": "desktop_not_running"}})
    }

    #[test]
    fn without_desktop_each_request_gets_desktop_not_running() -> anyhow::Result<()> {
        let mut browser = Browser::start(|| None)?;
        browser.send(&json!({"id": 1, "method": "status"}))?;
        assert_eq!(browser.recv()?, not_running(1));
        browser.send(&json!({"method": "status"}))?;
        browser.send_raw(b"not json")?;
        browser.send(&json!({"id": 2, "method": "unknown"}))?;
        assert_eq!(browser.recv()?, not_running(2));
        browser.close()
    }

    #[test]
    fn frames_are_relayed_unchanged_both_ways() -> anyhow::Result<()> {
        let (mut desktop, link) = FakeDesktop::pair()?;
        let mut link = Some(link);
        let mut browser = Browser::start(move || link.take())?;
        let request = br#"{"id":5, "method":"suggest","params":{"url":"https://a.com/"}}"#;
        browser.send_raw(request)?;
        assert_eq!(desktop.recv()?.as_deref(), Some(&request[..]));
        desktop.send(&json!({"event": "locked"}))?;
        assert_eq!(browser.recv()?, json!({"event": "locked"}));
        desktop.send(&json!({"id": 5, "result": {"unlocked": false, "items": []}}))?;
        assert_eq!(
            browser.recv()?,
            json!({"id": 5, "result": {"unlocked": false, "items": []}})
        );
        browser.close()?;
        assert_eq!(desktop.recv()?, None, "socket closed after stdin ends");
        Ok(())
    }

    #[test]
    fn desktop_started_later_is_picked_up_on_next_request() -> anyhow::Result<()> {
        let (links_tx, links_rx) = mpsc::channel::<Link>();
        let mut browser = Browser::start(move || links_rx.try_recv().ok())?;
        browser.send(&json!({"id": 1, "method": "status"}))?;
        assert_eq!(browser.recv()?, not_running(1));

        let (mut desktop, link) = FakeDesktop::pair()?;
        links_tx
            .send(link)
            .map_err(|_| anyhow::anyhow!("relay gone"))?;
        browser.send(&json!({"id": 2, "method": "status"}))?;
        let relayed: Value = serde_json::from_slice(&desktop.recv()?.unwrap_or_default())?;
        assert_eq!(relayed["id"], 2);
        browser.close()
    }

    #[test]
    fn desktop_restart_is_reconnected() -> anyhow::Result<()> {
        let (links_tx, links_rx) = mpsc::channel::<Link>();
        let (first, link) = FakeDesktop::pair()?;
        links_tx
            .send(link)
            .map_err(|_| anyhow::anyhow!("relay gone"))?;
        let mut browser = Browser::start(move || links_rx.try_recv().ok())?;
        drop(first);

        // Gone desktop: requests fail until a new one is reachable.
        let mut id = 0;
        loop {
            id += 1;
            browser.send(&json!({"id": id, "method": "status"}))?;
            if browser.recv()? == not_running(id) {
                break;
            }
        }
        let (mut second, link) = FakeDesktop::pair()?;
        links_tx
            .send(link)
            .map_err(|_| anyhow::anyhow!("relay gone"))?;
        browser.send(&json!({"id": 100, "method": "status"}))?;
        let relayed: Value = serde_json::from_slice(&second.recv()?.unwrap_or_default())?;
        assert_eq!(relayed["id"], 100);
        browser.close()
    }
}
