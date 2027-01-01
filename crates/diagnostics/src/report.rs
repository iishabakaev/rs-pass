//! Text of the diagnostic report (`docs/product/diagnostics.md` § Report): versions, platform,
//! settings, counts and log files; never names, contents or paths of the user's.

use std::fmt::Write as _;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::Path;

/// Tail of each log file kept in the report.
const LOG_TAIL: u64 = 256 * 1024;

#[derive(Debug)]
pub struct Report {
    /// Program and version, e.g. `rs-pass CLI 0.1.0`.
    pub app: String,
    /// Settings that change behavior, e.g. `("sync", "folder")`.
    pub features: Vec<(String, String)>,
    /// Vault files in the data dir.
    pub vaults: usize,
    /// Items per kind of the unlocked vault, or why they are not counted.
    pub items: Result<Vec<(String, usize)>, String>,
}

impl Report {
    /// The report with the `.log` files of `log_dir` (oldest first; missing folder: none).
    #[must_use]
    pub fn render(&self, log_dir: &Path) -> String {
        let mut out = String::from(
            "rs-pass diagnostic report\n\
             Check it before sending: versions, settings, counts and logs; no secrets, names, \
             item contents or file paths.\n\n",
        );
        let _ = writeln!(out, "app: {}", self.app);
        let _ = writeln!(out, "os: {}", os());
        for (name, value) in &self.features {
            let _ = writeln!(out, "{name}: {value}");
        }
        let _ = writeln!(out, "vault files: {}", self.vaults);
        match &self.items {
            Ok(kinds) if kinds.is_empty() => out.push_str("items: none\n"),
            Ok(kinds) => {
                let counts: Vec<String> = kinds.iter().map(|(k, n)| format!("{k} {n}")).collect();
                let _ = writeln!(out, "items: {}", counts.join(", "));
            }
            Err(reason) => {
                let _ = writeln!(out, "items: not counted ({reason})");
            }
        }
        logs(&mut out, log_dir);
        out
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn os() -> String {
    use sysinfo::System;
    let name = System::long_os_version().unwrap_or_else(|| std::env::consts::OS.to_owned());
    let kernel = System::kernel_version().unwrap_or_default();
    format!("{name} (kernel {kernel}), {}", std::env::consts::ARCH)
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn os() -> String {
    format!("{}, {}", std::env::consts::OS, std::env::consts::ARCH)
}

fn logs(out: &mut String, dir: &Path) {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "log"))
        .collect();
    files.sort();
    if files.is_empty() {
        out.push_str("logs: none\n");
    }
    for path in files {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        match tail(&path) {
            Ok((size, text)) => {
                let _ = writeln!(
                    out,
                    "\n== {name} ({size} bytes, last {} KiB kept) ==",
                    LOG_TAIL / 1024
                );
                out.push_str(&text);
            }
            Err(e) => {
                let _ = writeln!(out, "\n== {name}: not read ({}) ==", e.kind());
            }
        }
    }
}

fn tail(path: &Path) -> std::io::Result<(u64, String)> {
    let mut file = std::fs::File::open(path)?;
    let size = file.metadata()?.len();
    file.seek(SeekFrom::Start(size.saturating_sub(LOG_TAIL)))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok((size, String::from_utf8_lossy(&bytes).into_owned()))
}
