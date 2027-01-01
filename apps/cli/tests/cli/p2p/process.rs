//! Interactive CLI pairing children with private data directories and bounded waits.

use std::io::{BufRead as _, BufReader, Read, Write as _};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use crate::{PASSWORD, Vault};

const TIMEOUT: Duration = Duration::from_secs(30);

pub(super) struct Lines {
    incoming: Receiver<std::io::Result<String>>,
    pub(super) text: String,
}

impl Lines {
    fn new(from: impl Read + Send + 'static) -> Self {
        let (send, incoming) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(from).lines() {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            incoming,
            text: String::new(),
        }
    }

    fn next(&mut self, deadline: Instant) -> Option<String> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "P2P child output timed out");
        match self.incoming.recv_timeout(remaining) {
            Ok(line) => {
                let line = line.expect("read child output");
                self.text.push_str(&line);
                self.text.push('\n');
                Some(line)
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => None,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                panic!("P2P child output timed out")
            }
        }
    }

    pub(super) fn line(&mut self) -> String {
        self.next(Instant::now() + TIMEOUT)
            .expect("missing P2P child output")
    }

    pub(super) fn prefixed(&mut self, prefix: &str) -> String {
        let deadline = Instant::now() + TIMEOUT;
        while let Some(line) = self.next(deadline) {
            if line.starts_with(prefix) {
                return line;
            }
        }
        panic!("missing P2P child output prefix {prefix:?}")
    }

    fn drain(&mut self, deadline: Instant) {
        while self.next(deadline).is_some() {}
    }
}

pub(super) struct Running {
    child: Child,
    input: Option<ChildStdin>,
    pub(super) stdout: Lines,
    pub(super) stderr: Lines,
}

impl Running {
    pub(super) fn spawn(person: &Vault, args: &[&str]) -> Self {
        let mut child = Command::new(assert_cmd::cargo::cargo_bin!("rs-pass"))
            .env_remove("RS_PASS_VAULT")
            .env_remove("RS_PASS_SESSION")
            .env("RS_PASS_DATA_DIR", person.dir.path())
            .args(["--password-stdin", "--no-keystore", "--vault"])
            .arg(&person.path)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn rs-pass");
        let input = child.stdin.take();
        let stdout = Lines::new(child.stdout.take().expect("stdout"));
        let stderr = Lines::new(child.stderr.take().expect("stderr"));
        Self {
            child,
            input,
            stdout,
            stderr,
        }
    }

    pub(super) fn send(&mut self, text: &str) {
        writeln!(self.input.as_mut().expect("open stdin"), "{text}").expect("write child input");
    }

    pub(super) fn credentials(&mut self, person: &Vault) {
        self.send(&format!("{PASSWORD}\n{}", person.secret_key));
    }

    pub(super) fn finish(&mut self) -> ExitStatus {
        self.input.take();
        let deadline = Instant::now() + TIMEOUT;
        self.stdout.drain(deadline);
        self.stderr.drain(deadline);
        loop {
            if let Some(status) = self.child.try_wait().expect("child exit") {
                return status;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "P2P child did not exit");
            std::thread::sleep(remaining.min(Duration::from_millis(10)));
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
