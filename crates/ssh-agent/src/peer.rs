//! Connecting process: pid from socket peer credentials, start time and executable from the OS.

use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

/// Identity of the client process. `(pid, start_time)` is stable for the life of the process
/// and not reused by a later process with the same pid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub pid: i32,
    /// Seconds since the Unix epoch; `None` if the OS would not tell.
    pub start_time: Option<u64>,
    pub exe: Option<String>,
}

impl Peer {
    #[must_use]
    pub fn lookup(pid: i32) -> Self {
        let mut system = System::new();
        let os_pid = u32::try_from(pid).ok().map(Pid::from_u32);
        if let Some(os_pid) = os_pid {
            system.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[os_pid]),
                false,
                ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
            );
        }
        let process = os_pid.and_then(|p| system.process(p));
        Self {
            pid,
            start_time: process.map(sysinfo::Process::start_time).filter(|t| *t > 0),
            exe: process
                .and_then(|p| p.exe())
                .map(|p| p.display().to_string()),
        }
    }

    /// Key for remembered approvals; `None` when the process cannot be told apart from a
    /// later one reusing its pid.
    pub(crate) fn identity(&self) -> Option<(i32, u64)> {
        self.start_time.map(|t| (self.pid, t))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_process_has_start_time_and_exe() {
        let me = Peer::lookup(i32::try_from(std::process::id()).unwrap_or_default());
        assert!(me.identity().is_some());
        assert!(me.exe.is_some());
    }
}
