//! `run_with_secrets`: a program with secret values in its environment and/or a temp file, its
//! output returned with every injected value masked (`docs/product/ai-agents.md`).

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::Context as _;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt as _};
use zeroize::Zeroizing;

use crate::field::MASK;

#[cfg(windows)]
mod job;

/// Kept of stdout and of stderr each; the rest is read and dropped.
const MAX_OUTPUT: usize = 64 * 1024;
pub(crate) const DEFAULT_TIMEOUT: Duration = Duration::from_mins(2);
pub(crate) const MAX_TIMEOUT: Duration = Duration::from_mins(10);

/// What runs, with the resolved values.
pub(crate) struct Program<'a> {
    pub(crate) argv: &'a [String],
    pub(crate) cwd: &'a Path,
    pub(crate) env: Vec<(String, Zeroizing<String>)>,
    /// Written to a 0600 file whose path replaces `{}` in `argv`.
    pub(crate) file: Option<Zeroizing<String>>,
    pub(crate) timeout: Duration,
    pub(crate) inherit_env: bool,
}

#[derive(Debug, Serialize)]
pub(crate) struct Outcome {
    /// `None`: ended by a signal or the timeout.
    pub(crate) exit_code: Option<i32>,
    pub(crate) timed_out: bool,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    /// Output beyond the kept size was dropped.
    pub(crate) truncated: bool,
}

pub(crate) async fn run(program: Program<'_>) -> anyhow::Result<Outcome> {
    let (name, args) = program.argv.split_first().context("empty command")?;
    let values: Vec<&str> = program
        .env
        .iter()
        .map(|(_, v)| v.as_str())
        .chain(program.file.as_deref().map(String::as_str))
        .filter(|v| !v.is_empty())
        .collect();
    let temp = match &program.file {
        Some(text) => Some(crate::commands::secrets::private_temp(
            Path::new("secret"),
            text.as_bytes(),
        )?),
        None => None,
    };
    let shown_path = temp.as_ref().map(|(_, p)| p.to_string_lossy().into_owned());
    let args: Vec<String> = args
        .iter()
        .map(|a| match &shown_path {
            Some(path) => a.replace("{}", path),
            None => a.clone(),
        })
        .collect();
    let mut command = tokio::process::Command::new(name);
    if !program.inherit_env {
        command.env_clear();
    }
    command
        .args(&args)
        .current_dir(program.cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // Its own process group, so a timeout or cancel also ends what it started.
    #[cfg(unix)]
    command.process_group(0);
    #[cfg(windows)]
    command.creation_flags(windows_sys::Win32::System::Threading::CREATE_SUSPENDED);
    for (key, value) in &program.env {
        command.env(key, value.as_str());
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("cannot run {name}"))?;
    #[cfg(windows)]
    let group = job::Job::start(&child).context("cannot supervise program")?;
    #[cfg(unix)]
    let mut group = Group(child.id());
    let stdout = capture(child.stdout.take());
    let stderr = capture(child.stderr.take());
    let waited = tokio::time::timeout(program.timeout, async {
        let (status, out, err) = tokio::join!(child.wait(), stdout, stderr);
        (status, out, err)
    })
    .await;
    let (exit_code, timed_out, out, err) = if let Ok((status, out, err)) = waited {
        let status = status?;
        #[cfg(windows)]
        group.release()?;
        #[cfg(unix)]
        {
            group.0 = None;
        }
        (status.code(), false, out, err)
    } else {
        #[cfg(any(unix, windows))]
        drop(group);
        let _ = child.kill().await;
        (None, true, Captured::default(), Captured::default())
    };
    drop(temp);
    Ok(Outcome {
        exit_code,
        timed_out,
        truncated: out.truncated || err.truncated,
        stdout: mask(&out.bytes, &values, out.truncated),
        stderr: mask(&err.bytes, &values, err.truncated),
    })
}

/// Kills the program's process group when dropped: on timeout, and when the call is cancelled
/// (`rs-pass mcp` ends) while the program runs. Cleared once the program has exited on its own.
#[cfg(unix)]
struct Group(Option<u32>);

#[cfg(unix)]
impl Drop for Group {
    fn drop(&mut self) {
        if let Some(pid) = self
            .0
            .and_then(|p| i32::try_from(p).ok())
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
    }
}

struct Captured {
    bytes: Zeroizing<Vec<u8>>,
    truncated: bool,
}

impl Default for Captured {
    /// Allocated once at full size: a growing buffer would free unwiped copies.
    fn default() -> Self {
        Self {
            bytes: Zeroizing::new(Vec::with_capacity(MAX_OUTPUT)),
            truncated: false,
        }
    }
}

async fn capture(pipe: Option<impl AsyncRead + Unpin>) -> Captured {
    let mut out = Captured::default();
    let Some(mut pipe) = pipe else {
        return out;
    };
    let mut buf = Zeroizing::new(vec![0u8; 8192]);
    loop {
        match pipe.read(buf.as_mut_slice()).await {
            Ok(0) | Err(_) => return out,
            Ok(n) => {
                let room = MAX_OUTPUT.saturating_sub(out.bytes.len());
                let chunk = buf.get(..n).unwrap_or_default();
                out.bytes
                    .extend_from_slice(chunk.get(..room.min(n)).unwrap_or_default());
                out.truncated |= n > room;
            }
        }
    }
}

/// Every occurrence of a value replaced by [`MASK`], longest values first; then UTF-8 (lossy).
fn mask(output: &[u8], values: &[&str], truncated: bool) -> String {
    let mut sorted: Vec<&[u8]> = values
        .iter()
        .map(|v| v.as_bytes())
        .filter(|v| !v.is_empty())
        .collect();
    sorted.sort_by_key(|v| std::cmp::Reverse(v.len()));
    // Room for the worst case (every byte a masked value), so the buffer never reallocates.
    let shortest = sorted.last().map_or(MASK.len(), |v| v.len());
    let grow = MASK.len().div_ceil(shortest).max(1);
    let mut out = Zeroizing::new(Vec::with_capacity(output.len() * grow));
    let mut rest = output;
    let mut covered = 0;
    while let Some((&first, tail)) = rest.split_first() {
        // Check a possible cut against the original bytes, without shortening an
        // earlier complete match whose suffix is also a prefix.
        if truncated
            && sorted
                .iter()
                .any(|v| v.len() > rest.len() && v.starts_with(rest))
        {
            break;
        }
        if let Some(value) = sorted.iter().find(|v| rest.starts_with(v)) {
            if covered == 0 {
                out.extend_from_slice(MASK.as_bytes());
            }
            if !truncated {
                rest = rest.get(value.len()..).unwrap_or_default();
                continue;
            }
            // An overlapping occurrence may extend from inside this match to the cut.
            covered = covered.max(value.len());
        }
        if covered == 0 {
            out.push(first);
        } else {
            covered -= 1;
        }
        rest = tail;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_value_is_masked_longest_first() {
        let values = ["abc", "abcdef", "zz"];
        assert_eq!(
            mask(b"x abcdef y abc zzz", &values, false),
            "x ******** y ******** ********z"
        );
        assert_eq!(mask(b"none here", &values, false), "none here");
    }

    #[test]
    fn a_tail_cut_inside_a_value_is_dropped() {
        assert_eq!(mask(b"token: s3cr", &["s3cret"], true), "token: ");
        assert_eq!(
            mask(b"token: ABCDABCDAB", &["ABCDAB"], true),
            "token: ********"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn repeated_prefix_at_both_output_limits_is_never_exposed() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let script = dir.path().join("output");
        std::fs::write(
            &script,
            r#"printf "%${1}s%s!" '' "$MARKER"
printf "%${1}s%s!" '' "$MARKER" >&2
"#,
        )?;
        let marker = "ABCDAB";
        for visible in [marker.len(), marker.len() - 1, 2] {
            let padding = MAX_OUTPUT - visible;
            let argv = ["/bin/sh".into(), "output".into(), padding.to_string()];
            let result = run(Program {
                argv: &argv,
                cwd: dir.path(),
                env: vec![("MARKER".into(), Zeroizing::new(marker.into()))],
                file: None,
                timeout: Duration::from_secs(5),
                inherit_env: false,
            })
            .await?;
            assert_eq!(result.exit_code, Some(0));
            assert!(result.truncated);
            for output in [result.stdout, result.stderr] {
                let tail = output
                    .strip_prefix(&" ".repeat(padding))
                    .expect("safe prefix");
                assert_eq!(tail, if visible == marker.len() { MASK } else { "" });
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_timeout_ends_the_programs_children_too() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let pids = dir.path().join("pids");
        let script = format!("sleep 30 & echo $! > '{}'; wait", pids.display());
        let argv = ["sh".to_owned(), "-c".to_owned(), script];
        let outcome = run(Program {
            argv: &argv,
            cwd: dir.path(),
            env: Vec::new(),
            file: None,
            timeout: Duration::from_millis(500),
            inherit_env: true,
        })
        .await?;
        assert!(outcome.timed_out);
        let pid: i32 = std::fs::read_to_string(&pids)?.trim().parse()?;
        let pid = rustix::process::Pid::from_raw(pid).expect("pid");
        // Killed at once; init reaps it soon after.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while rustix::process::test_kill_process(pid).is_ok() {
            assert!(std::time::Instant::now() < deadline, "sleep survived");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok(())
    }
}
