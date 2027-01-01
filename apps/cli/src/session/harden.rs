//! Unlock session agent hardening (threat model TM-027): its memory holds the account keys,
//! so it leaves no core file and same-user debuggers cannot attach to it.

use anyhow::Context as _;
use rustix::process::{Resource, Rlimit, setrlimit};

/// Before the keys enter memory; a failure stops the agent.
pub(crate) fn harden() -> anyhow::Result<()> {
    no_core_dumps()?;
    deny_attach()
}

/// Core file size limit 0, soft and hard: a crash writes no core file.
fn no_core_dumps() -> anyhow::Result<()> {
    let zero = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, zero).context("cannot disable core dumps (RLIMIT_CORE)")
}

/// Not dumpable: no core dump even through a `core_pattern` pipe, and same-user processes
/// without `CAP_SYS_PTRACE` can neither `ptrace` it nor read `/proc/<pid>/mem` or `environ`.
#[cfg(target_os = "linux")]
fn deny_attach() -> anyhow::Result<()> {
    use rustix::process::{DumpableBehavior, set_dumpable_behavior};
    set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .context("cannot make the session agent non-dumpable (PR_SET_DUMPABLE)")
}

#[cfg(target_os = "macos")]
fn deny_attach() -> anyhow::Result<()> {
    macos::deny_attach()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn deny_attach() -> anyhow::Result<()> {
    Ok(())
}

#[cfg(target_os = "macos")]
#[expect(
    unsafe_code,
    reason = "ptrace(PT_DENY_ATTACH): no safe wrapper in nix or rustix"
)]
mod macos {
    use anyhow::Context as _;

    /// Later `ptrace` attach requests (lldb, same-user debuggers) fail. A process traced
    /// already exits with status `ENOTSUP` instead (ptrace(2)).
    pub(super) fn deny_attach() -> anyhow::Result<()> {
        // SAFETY:
        // Operation: FFI call of the C function `ptrace` through `libc::ptrace`.
        // Required contract: the Rust declaration matches the C prototype, and every
        // pointer argument is valid for whatever the callee does with it.
        // - DEPENDENCY LEMMA: libc 0.2.191 declares it for Apple targets as
        //   `fn(c_int, pid_t, *mut c_char, c_int) -> c_int`, matching
        //   `int ptrace(int, pid_t, caddr_t, int)` of `<sys/ptrace.h>` (`caddr_t` = `char *`).
        // - DEPENDENCY LEMMA: ptrace(2) on macOS: for `PT_DENY_ATTACH` "all other arguments
        //   are ignored"; it only sets a flag on the calling process. `addr` is null anyway,
        //   so no memory is read or written through it.
        // - LOCAL FACT: all arguments are integer constants or null; no Rust reference,
        //   allocation, invariant or callback is involved.
        // Postcondition: the call returns 0 or -1 with `errno` set; the only state change is
        // the kernel's per-process deny-attach flag (or the documented exit of a process
        // that is being traced already, which ends it without returning to Rust code).
        let result = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
        if result == -1 {
            return Err(std::io::Error::last_os_error())
                .context("cannot deny debugger attach (PT_DENY_ATTACH)");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_limit_is_zero() -> anyhow::Result<()> {
        no_core_dumps()?;
        let limit = rustix::process::getrlimit(Resource::Core);
        assert_eq!(limit.current, Some(0));
        assert_eq!(limit.maximum, Some(0));
        Ok(())
    }

    // macOS `PT_DENY_ATTACH` is not called here: it ends a test run under a debugger.
    #[cfg(target_os = "linux")]
    #[test]
    fn not_dumpable() -> anyhow::Result<()> {
        use rustix::process::{DumpableBehavior, dumpable_behavior};
        deny_attach()?;
        assert_eq!(dumpable_behavior()?, DumpableBehavior::NotDumpable);
        Ok(())
    }
}
