//! Tokio exposes the process handle but closes the primary thread handle at spawn.
#![expect(unsafe_code, reason = "Win32 job and thread APIs require FFI")]

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null;

use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{
    GetProcessIdOfThread, OpenThread, ResumeThread, THREAD_QUERY_LIMITED_INFORMATION,
    THREAD_SUSPEND_RESUME,
};

pub(super) struct Job(OwnedHandle);

impl Job {
    /// The caller keeps `kill_on_drop` armed even if assignment fails.
    pub(super) fn start(child: &tokio::process::Child) -> io::Result<Self> {
        // SAFETY: null selects default security and an unnamed, non-inheritable job.
        let raw = unsafe { CreateJobObjectW(null(), null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: success transferred the unique, CloseHandle-compatible job handle.
        let job = Self(unsafe { OwnedHandle::from_raw_handle(raw) });
        job.limits(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)?;
        let process = child
            .raw_handle()
            .ok_or_else(|| io::Error::other("missing process"))?;
        // SAFETY: both owners outlive the call, which borrows the two live handles.
        if unsafe { AssignProcessToJobObject(job.0.as_raw_handle(), process) } == 0 {
            return Err(io::Error::last_os_error());
        }
        resume(
            child
                .id()
                .ok_or_else(|| io::Error::other("missing process id"))?,
        )?;
        Ok(job)
    }

    /// Preserve normal completion semantics for detached descendants.
    pub(super) fn release(self) -> io::Result<()> {
        self.limits(0)
    }

    fn limits(&self, flags: u32) -> io::Result<()> {
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = flags;
        let size = u32::try_from(size_of_val(&info)).expect("Win32 job information size");
        // SAFETY: the owned job is live. The selected class matches the initialized
        // repr(C) buffer, whose full byte length is passed for this synchronous read.
        if unsafe {
            SetInformationJobObject(
                self.0.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                size,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

fn resume(pid: u32) -> io::Result<()> {
    // SAFETY: thread snapshots ignore the process id and take no pointers.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: success transferred a fresh snapshot handle closed by CloseHandle.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut entry = THREADENTRY32::default();
    let size = u32::try_from(size_of_val(&entry)).expect("Win32 thread entry size");
    entry.dwSize = size;
    // SAFETY: snapshot remains live and entry is a full writable THREADENTRY32.
    let mut found = unsafe { Thread32First(snapshot.as_raw_handle(), &raw mut entry) };
    while found != 0 {
        if entry.th32OwnerProcessID == pid {
            return resume_thread(pid, entry.th32ThreadID);
        }
        entry.dwSize = size;
        // SAFETY: same live snapshot and exclusive buffer with restored byte count.
        found = unsafe { Thread32Next(snapshot.as_raw_handle(), &raw mut entry) };
    }
    Err(io::Error::last_os_error())
}

fn resume_thread(pid: u32, tid: u32) -> io::Result<()> {
    let rights = THREAD_QUERY_LIMITED_INFORMATION | THREAD_SUSPEND_RESUME;
    // SAFETY: only scalar inputs. A vanished thread causes a checked null return.
    let raw = unsafe { OpenThread(rights, 0, tid) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenThread returned a new owned handle that requires CloseHandle.
    let thread = unsafe { OwnedHandle::from_raw_handle(raw) };
    // SAFETY: the live thread handle has query rights. Recheck ownership after
    // opening because thread ids can be reused between snapshot and OpenThread.
    if unsafe { GetProcessIdOfThread(thread.as_raw_handle()) } != pid {
        return Err(io::Error::other("unexpected thread owner"));
    }
    // SAFETY: same checked handle with suspend/resume rights, borrowed for the call.
    if unsafe { ResumeThread(thread.as_raw_handle()) } != 1 {
        return Err(io::Error::other("cannot resume suspended program"));
    }
    Ok(())
}
