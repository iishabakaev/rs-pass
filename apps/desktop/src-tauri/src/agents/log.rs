//! Local use log of AI agents (`<data dir>/agents-log.json`): agent, tool, item and vault ids,
//! time, outcome; never values or titles (resolved on display while unlocked). Newest last,
//! capped at [`MAX_ENTRIES`]. This device only.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};

pub const MAX_ENTRIES: usize = 500;
const FILE: &str = "agents-log.json";

/// Serializes read-modify-write of the file.
static FILE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub at_ms: i64,
    pub agent: String,
    /// `search`, `run`, `create` or `fill`.
    pub tool: String,
    pub item: Option<String>,
    pub vault: Option<String>,
    /// `false`: denied, or not answered.
    pub allowed: bool,
}

fn path(data_dir: &Path) -> PathBuf {
    data_dir.join(FILE)
}

pub fn read(data_dir: &Path) -> Vec<Entry> {
    let _lock = FILE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    load(&path(data_dir))
}

fn load(path: &Path) -> Vec<Entry> {
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// Best effort: a log that cannot be written must not fail the request (it only warns).
pub fn append(data_dir: &Path, entries: impl IntoIterator<Item = Entry>) {
    let _lock = FILE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let file = path(data_dir);
    let mut all = load(&file);
    all.extend(entries);
    let excess = all.len().saturating_sub(MAX_ENTRIES);
    all.drain(..excess);
    if let Err(e) = write(&file, &all) {
        tracing::warn!(kind = ?e.kind(), "AI agent use not logged");
    }
}

pub fn clear(data_dir: &Path) -> std::io::Result<()> {
    let _lock = FILE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    match std::fs::remove_file(path(data_dir)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn write(file: &Path, entries: &[Entry]) -> std::io::Result<()> {
    let json = serde_json::to_vec(entries).map_err(std::io::Error::other)?;
    let tmp = file.with_extension("json.tmp");
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, file)
}
