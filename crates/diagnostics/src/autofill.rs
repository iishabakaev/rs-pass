//! Bounded, allowlisted failures shared by native autofill providers and the app report.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

mod code;
pub use code::failure_code;

const FILE: &str = "autofill-diagnostics.txt";
const LIMIT: usize = 100;
const TAIL: u64 = 32 * 1024;

struct Entry {
    line: String,
    code: String,
}

/// Records fixed tokens only. Invalid input, contention and I/O failures are ignored so
/// diagnostics never prevent autofill. No error messages or user data are accepted.
pub fn record(data_dir: &Path, provider: &str, step: &str, cause: &str, status: Option<i32>) {
    let at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_millis());
    let line = format!("{at} {provider} {step} {cause} {}", status_text(status));
    if let Some(entry) = canonical(&line) {
        let _ = store(data_dir, entry);
    }
}

/// Safe recent entries, oldest first, including when the account is locked. Missing storage
/// means no failures; unreadable or busy storage gets a fixed unavailable label.
#[must_use]
pub fn render(data_dir: &Path) -> String {
    let entries = (|| {
        let mut file = File::open(data_dir.join(FILE))?;
        file.try_lock_shared()
            .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?;
        read(&mut file)
    })();
    match entries {
        Ok(entries) if !entries.is_empty() => format!(
            "\n== mobile autofill failures (Unix milliseconds, provider, step, cause, OS status, code) ==\n{}\n",
            entries
                .into_iter()
                .map(|entry| format!("{} [{}]", entry.line, entry.code))
                .collect::<Vec<_>>()
                .join("\n")
        ),
        Ok(_) => "\nmobile autofill failures: none\n".into(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            "\nmobile autofill failures: none\n".into()
        }
        Err(_) => "\nmobile autofill failures: unavailable\n".into(),
    }
}

fn store(data_dir: &Path, entry: Entry) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(data_dir.join(FILE))?;
    // Lock the same inode during read/replace; no rename that could strand another writer.
    file.try_lock()
        .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?;
    let mut entries = read(&mut file)?;
    if entries.len() == LIMIT {
        entries.pop_front();
    }
    entries.push_back(entry);
    file.rewind()?;
    file.set_len(0)?;
    for line in entries {
        writeln!(file, "{}", line.line)?;
    }
    Ok(())
}

fn read(file: &mut File) -> io::Result<VecDeque<Entry>> {
    let start = file.metadata()?.len().saturating_sub(TAIL);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.take(TAIL).read_to_end(&mut bytes)?;
    let text = String::from_utf8_lossy(&bytes);
    let mut entries = VecDeque::new();
    for line in text.lines().skip(usize::from(start > 0)) {
        if let Some(entry) = canonical(line) {
            if entries.len() == LIMIT {
                entries.pop_front();
            }
            entries.push_back(entry);
        }
    }
    Ok(entries)
}

fn canonical(line: &str) -> Option<Entry> {
    let mut fields = line.split_ascii_whitespace();
    let at = fields.next()?.parse::<u64>().ok().filter(|at| *at > 0)?;
    let provider = fields.next()?;
    let step = fields.next()?;
    let cause = fields.next()?;
    let status = match fields.next()? {
        "-" => None,
        number => Some(number.parse::<i32>().ok()?),
    };
    if fields.next().is_some() {
        return None;
    }
    Some(Entry {
        line: format!("{at} {provider} {step} {cause} {}", status_text(status)),
        code: failure_code(provider, step, cause, status)?,
    })
}

fn status_text(status: Option<i32>) -> String {
    status.map_or_else(|| "-".into(), |number| number.to_string())
}

#[cfg(test)]
mod tests;
