//! A one-read plaintext stream; never block on a reader after the command exits.

use std::fs::File;
use std::io::{ErrorKind, Write as _};
use std::path::Path;
use std::process::{Child, Command, ExitStatus};

use anyhow::{Context as _, bail};
use nix::sys::stat::Mode;
use nix::unistd::mkfifo;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{OFlags, open};
use rustix::io::Errno;

// Bound how long an unopened or full FIFO can postpone noticing the child's exit.
const EXIT_CHECK: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: 20_000_000,
};

pub(super) fn run(
    name_hint: &Path,
    plain: &[u8],
    command: &[String],
) -> anyhow::Result<ExitStatus> {
    let (_dir, path) = super::private_path(name_hint)?;
    mkfifo(&path, Mode::S_IRUSR | Mode::S_IWUSR).context("cannot create secret FIFO")?;
    let shown = path.to_string_lossy();
    let (program, args) = command.split_first().context("no command")?;
    let mut child = Command::new(program)
        .args(args.iter().map(|arg| arg.replace("{}", &shown)))
        .env_remove(crate::commands::service::TOKEN_ENV)
        .spawn()
        .with_context(|| format!("cannot run {program}"))?;
    let result = deliver(&mut child, &path, plain);
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn deliver(child: &mut Child, path: &Path, mut plain: &[u8]) -> anyhow::Result<ExitStatus> {
    let mut writer = None;
    loop {
        if let Some(status) = child.try_wait().context("cannot wait for command")? {
            return Ok(status);
        }
        let Some(output) = writer.as_mut() else {
            match open(
                path,
                OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                rustix::fs::Mode::empty(),
            ) {
                Ok(fd) => writer = Some(File::from(fd)),
                Err(Errno::NXIO) => pause(&mut [])?,
                Err(Errno::INTR) => {}
                Err(error) => return Err(error).context("cannot open secret FIFO"),
            }
            continue;
        };
        if plain.is_empty() {
            break;
        }
        match output.write(plain) {
            Ok(0) => bail!("cannot write secret FIFO: zero-length write"),
            Ok(count) => plain = &plain[count..],
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                pause(&mut [PollFd::new(output, PollFlags::OUT)])?;
            }
            // Like a pipeline, a command may intentionally read only a prefix.
            Err(error) if error.kind() == ErrorKind::BrokenPipe => break,
            Err(error) => return Err(error).context("cannot write secret FIFO"),
        }
    }
    drop(writer);
    child.wait().context("cannot wait for command")
}

fn pause(descriptors: &mut [PollFd<'_>]) -> anyhow::Result<()> {
    match poll(descriptors, Some(&EXIT_CHECK)) {
        Ok(_) | Err(Errno::INTR) => Ok(()),
        Err(error) => Err(error).context("cannot wait for secret FIFO"),
    }
}
