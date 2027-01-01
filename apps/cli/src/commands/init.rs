use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use clap::Args;
use rs_pass_generator::strength;
use rs_pass_vault::{EmergencyKit, Vault};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::secret_file;
use crate::session::Context;

/// Below this zxcvbn score the password is reported as weak.
const MIN_SCORE: u8 = 3;

#[derive(Debug, Args)]
pub(crate) struct InitArgs {
    /// Also write the Emergency Kit to this file (mode 0600, must not exist).
    #[arg(long)]
    kit: Option<PathBuf>,
}

pub(crate) fn run(ctx: &mut Context, args: &InitArgs) -> anyhow::Result<()> {
    if ctx.path.exists() {
        bail!("vault already exists: {}", ctx.path.display());
    }
    if let Some(file) = args.kit.as_ref().filter(|f| f.exists()) {
        bail!("kit file already exists: {}", file.display());
    }
    let password = new_password(ctx)?;
    if let Some(dir) = ctx.path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    let mut file_error = None;
    let (_vault, kit) = Vault::create_with_kit_delivery(&ctx.path, &password, |kit| {
        file_error = deliver_kit(kit, args.kit.as_deref())?;
        Ok(())
    })
    .context("vault creation failed; do not rely on any kit from this attempt")?;
    ctx.remember_key(kit.vault_id, &kit.secret_key);
    if let Some(error) = file_error {
        return Err(error.context("vault created; copy the Emergency Kit above"));
    }
    eprintln!(
        "Print or store the Emergency Kit offline; the Secret Key is needed on every new device."
    );
    Ok(())
}

/// Preserve each command's handling of an optional file failure when stdout worked.
pub(super) fn deliver_kit(
    kit: &EmergencyKit,
    path: Option<&Path>,
) -> rs_pass_vault::Result<Option<anyhow::Error>> {
    let text = kit.to_text();
    let bytes = text.expose_secret().as_bytes();
    let mut line = Zeroizing::new(Vec::with_capacity(bytes.len() + 1));
    line.extend_from_slice(bytes);
    line.push(b'\n');
    let file = path.map(|path| {
        secret_file::publish_new(path, |file| write_kit(file, &line), fs::File::sync_all)?;
        eprintln!("Emergency Kit written to {}", path.display());
        Ok(())
    });
    finish_delivery(crate::write_required_stdout(&line).is_ok(), file)
}

fn write_kit(mut writer: impl Write, line: &[u8]) -> io::Result<()> {
    writer.write_all(line)?;
    writer.flush()
}

fn finish_delivery(
    printed: bool,
    file: Option<anyhow::Result<()>>,
) -> rs_pass_vault::Result<Option<anyhow::Error>> {
    if printed {
        return Ok(file.and_then(Result::err));
    }
    if matches!(file, Some(Ok(()))) {
        eprintln!("warning: cannot print Emergency Kit; keep the kit file");
        return Ok(None);
    }
    // A raw BrokenPipe would make main report success.
    Err(rs_pass_vault::Error::Io {
        op: "Emergency Kit delivery",
        source: io::Error::other("cannot write the kit to stdout or a kit file"),
    })
}

fn new_password(ctx: &mut Context) -> anyhow::Result<SecretString> {
    let password = ctx.password("New master password")?;
    if ctx.input.is_terminal() {
        let repeat = ctx.password("Repeat master password")?;
        if repeat.expose_secret() != password.expose_secret() {
            bail!("passwords differ");
        }
    }
    let score = strength(&password, &[]).score;
    if score < MIN_SCORE {
        eprintln!(
            "warning: weak master password (strength {score}/4); consider `rs-pass generate --passphrase`"
        );
        if ctx.input.is_terminal() && !ctx.input.confirm("Use it anyway?")? {
            bail!("aborted");
        }
    }
    Ok(password)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_write_requires_a_complete_file() {
        let short = || write_kit(&mut [0; 2][..], b"kit");
        let failed = || Some(short().map_err(Into::into));
        assert!(finish_delivery(short().is_ok(), failed()).is_err());
        assert!(finish_delivery(short().is_ok(), Some(Ok(()))).is_ok());
        assert!(
            finish_delivery(write_kit(io::sink(), b"kit").is_ok(), failed())
                .expect("stdout delivered")
                .is_some()
        );
    }

    fn failed_file_can_be_retried(
        write: impl FnOnce(&mut fs::File) -> io::Result<()>,
        sync: impl FnOnce(&fs::File) -> io::Result<()>,
    ) {
        let dir = tempfile::tempdir().expect("private directory");
        let path = dir.path().join("kit.txt");
        let failed = secret_file::publish_new(&path, write, sync);
        assert!(failed.is_err());
        assert_eq!(fs::read_dir(dir.path()).expect("entries").count(), 0);
        let warning = finish_delivery(true, Some(failed))
            .expect("stdout delivered")
            .expect("file warning");
        assert!(finish_delivery(false, Some(Err(warning))).is_err());
        secret_file::publish_new(&path, |f| write_kit(f, b"complete"), fs::File::sync_all)
            .expect("retry");
        assert_eq!(fs::read(&path).expect("file"), b"complete");
        assert_eq!(fs::read_dir(dir.path()).expect("entries").count(), 1);
    }

    #[test]
    fn partial_write_leaves_no_kit() {
        failed_file_can_be_retried(
            |file| {
                file.write_all(b"first fragment")?;
                Err(io::Error::other("write failed"))
            },
            |_| panic!("must not sync an incomplete kit"),
        );
    }

    #[test]
    fn failed_sync_leaves_no_kit() {
        failed_file_can_be_retried(
            |file| write_kit(file, b"complete"),
            |_| Err(io::Error::other("sync failed")),
        );
    }

    #[test]
    fn competing_output_survives_kit_publication() {
        let dir = tempfile::tempdir().expect("private directory");
        let path = dir.path().join("kit.txt");
        let result = secret_file::publish_new(
            &path,
            |file| write_kit(file, b"complete"),
            |file| {
                file.sync_all()?;
                fs::File::create_new(&path)?.write_all(b"other")
            },
        );
        assert!(result.is_err());
        assert_eq!(fs::read(&path).expect("competing output"), b"other");
        assert_eq!(fs::read_dir(dir.path()).expect("entries").count(), 1);
    }
}
