//! Untrusted log input contributes only fixed tokens, HTTP status numbers and known error codes.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::Path;

use serde::Deserialize;

const MAX_BYTES: u64 = 256 * 1024;
const MAX_EVENTS: usize = 100;

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    fn token(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct Fields {
    status: Option<u16>,
    code: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Event {
    level: Level,
    #[serde(default)]
    fields: Fields,
}

pub(super) fn append(out: &mut String, path: Option<&Path>) {
    out.push_str("[recent errors]\n");
    let Some(path) = path else {
        out.push_str("logs: not supplied\n");
        return;
    };
    match read(path) {
        Ok((bytes, skipped_first)) => append_events(out, &bytes, skipped_first),
        Err(_) => out.push_str("logs: unavailable\n"),
    }
}

fn read(path: &Path) -> std::io::Result<(Vec<u8>, bool)> {
    // Reject directories and special files before open: a FIFO would block collecting.
    if !std::fs::metadata(path)?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let offset = metadata.len().saturating_sub(MAX_BYTES);
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES).read_to_end(&mut bytes)?;
    Ok((bytes, offset != 0))
}

fn append_events(out: &mut String, bytes: &[u8], skipped_first: bool) {
    let mut events = VecDeque::with_capacity(MAX_EVENTS);
    for line in bytes
        .split(|byte| *byte == b'\n')
        .skip(usize::from(skipped_first))
    {
        let Ok(event) = serde_json::from_slice::<Event>(line) else {
            continue;
        };
        let status = event
            .fields
            .status
            .filter(|status| (400..=599).contains(status));
        let code = event.fields.code.as_deref().and_then(super::code::known);
        if !matches!(event.level, Level::Warn | Level::Error) && status.is_none() && code.is_none()
        {
            continue;
        }
        if events.len() == MAX_EVENTS {
            events.pop_front();
        }
        events.push_back((event.level, status, code));
    }
    let _ = writeln!(
        out,
        "log_tail_bytes_limit: {MAX_BYTES}\nerror_events: {}",
        events.len()
    );
    for (level, status, code) in events {
        let _ = write!(out, "level={}", level.token());
        if let Some(status) = status {
            let _ = write!(out, " status={status}");
        }
        if let Some(code) = code {
            let _ = write!(out, " code={code}");
        }
        out.push('\n');
    }
}
