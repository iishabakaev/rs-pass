//! Copy a secret, then clear it unless the user copied something else meanwhile.
//!
//! macOS and Windows keep the clipboard after this process ends: a detached `rs-pass
//! __clear-clipboard` child waits and clears, the command returns at once. The child gets
//! only the SHA-256 of the value, on stdin (never in the process list). X11/Wayland content
//! lives in the copying process, so there the command itself waits.

use std::time::Duration;

use anyhow::Context;
use arboard::Clipboard;
use clap::Args;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

/// `clear_after`: `None` leaves the value on the clipboard.
pub(crate) fn copy(value: &str, clear_after: Option<Duration>) -> anyhow::Result<()> {
    let mut clipboard = Clipboard::new().context("clipboard unavailable")?;
    // Excluded from clipboard history and cloud sync where the OS supports it.
    let set = clipboard.set();
    #[cfg(target_os = "macos")]
    let set = arboard::SetExtApple::exclude_from_history(set);
    #[cfg(windows)]
    let set = arboard::SetExtWindows::exclude_from_history(set);
    #[cfg(all(
        unix,
        not(any(target_os = "macos", target_os = "android", target_os = "emscripten"))
    ))]
    let set = {
        // X11/Wayland content lives in this process: without a timer, serve it
        // until another app takes the clipboard.
        let set = arboard::SetExtLinux::exclude_from_history(set);
        if clear_after.is_none() {
            eprintln!("Serving the clipboard until something else is copied.");
            arboard::SetExtLinux::wait(set)
        } else {
            set
        }
    };
    set.text(value).context("cannot copy to clipboard")?;
    let Some(clear_after) = clear_after else {
        eprintln!("Copied.");
        return Ok(());
    };
    if cfg!(any(target_os = "macos", windows)) {
        spawn_clearer(&digest(value), clear_after)?;
        eprintln!("Copied; clears in {}s.", clear_after.as_secs());
        return Ok(());
    }
    eprintln!("Copied. Clearing in {}s.", clear_after.as_secs());
    std::thread::sleep(clear_after);
    clear_if(&mut clipboard, &digest(value))
}

/// Hidden `__clear-clipboard`: the SHA-256 (hex) of the copied value is the first stdin line.
#[derive(Debug, Args)]
pub(crate) struct ClearArgs {
    /// Seconds to wait before clearing.
    #[arg(long)]
    after: u64,
}

pub(crate) fn clear_later(args: &ClearArgs) -> anyhow::Result<()> {
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    let expected = hex_digest(line.trim())?;
    std::thread::sleep(Duration::from_secs(args.after));
    clear_if(&mut Clipboard::new()?, &expected)
}

/// Clears the clipboard if it still holds the value whose SHA-256 is `expected`.
fn clear_if(clipboard: &mut Clipboard, expected: &[u8; 32]) -> anyhow::Result<()> {
    let current = Zeroizing::new(clipboard.get_text().unwrap_or_default());
    if holds(&current, expected) {
        clipboard.clear().context("cannot clear clipboard")?;
    }
    Ok(())
}

fn holds(current: &str, expected: &[u8; 32]) -> bool {
    bool::from(digest(current).ct_eq(expected))
}

fn digest(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}

fn hex_digest(text: &str) -> anyhow::Result<[u8; 32]> {
    let mut out = [0_u8; 32];
    anyhow::ensure!(text.len() == 64, "expected a SHA-256 in hex");
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair)?;
        *byte = u8::from_str_radix(pair, 16).context("expected a SHA-256 in hex")?;
    }
    Ok(out)
}

/// Starts the detached clearer in its own process group (a closed terminal or Ctrl-C does
/// not stop it) and hands it the digest.
fn spawn_clearer(digest: &[u8; 32], after: Duration) -> anyhow::Result<()> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["__clear-clipboard", "--after", &after.as_secs().to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    #[cfg(windows)]
    {
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        std::os::windows::process::CommandExt::creation_flags(
            &mut command,
            DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
        );
    }
    let mut child = command
        .spawn()
        .context("cannot start the clipboard clearer")?;
    let mut stdin = child.stdin.take().context("clipboard clearer stdin")?;
    stdin.write_all(format!("{}\n", hex(digest)).as_bytes())?;
    Ok(())
}

fn hex(digest: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    digest.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clears_only_the_copied_value() -> anyhow::Result<()> {
        let copied = digest("hunter2");
        let passed = hex_digest(&hex(&copied))?;
        assert!(holds("hunter2", &passed));
        assert!(!holds("something else", &passed));
        assert!(!holds("", &passed));
        assert!(hex_digest("abc").is_err());
        assert!(hex_digest(&"zz".repeat(32)).is_err());
        Ok(())
    }
}
