//! Win32 contracts: `GetTokenInformation`, `SetEntriesInAclW`, `GetSecurityInfo`,
//! `GetAce` and `GetSecurityDescriptorControl` on learn.microsoft.com/windows/win32/api.
//! The opted-in windows-sys 0.61 bindings preserve their C layouts and contracts.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::mem::{size_of, size_of_val};
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GetSecurityInfo, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, SET_ACCESS,
    SetEntriesInAclW, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION,
    EqualSid, GetAce, GetAclInformation, GetLengthSid, GetSecurityDescriptorControl,
    GetTokenInformation, InitializeSecurityDescriptor, IsValidAcl, IsValidSid, NO_INHERITANCE,
    OWNER_SECURITY_INFORMATION, PSID, SE_DACL_PRESENT, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES,
    SECURITY_DESCRIPTOR, SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
    SetSecurityDescriptorOwner, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
use windows_sys::Win32::System::SystemServices::{
    ACCESS_ALLOWED_ACE_TYPE, SECURITY_DESCRIPTOR_REVISION, SID_MAX_SUB_AUTHORITIES,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

struct LocalMemory(*mut c_void);

impl Drop for LocalMemory {
    fn drop(&mut self) {
        // SAFETY: every non-null value originates from SetEntriesInAclW or
        // GetSecurityInfo, both requiring LocalFree. This guard is their sole
        // owner and no pointer into the allocation is used after its drop.
        unsafe { LocalFree(self.0) };
    }
}

// Heap-backed TOKEN_USER plus SID. The vector is never resized after filling.
struct User(Vec<usize>);

impl User {
    fn current() -> io::Result<Self> {
        let mut handle = ptr::null_mut();
        // SAFETY: GetCurrentProcess has no preconditions. OpenProcessToken receives
        // its live pseudo-handle and an exclusive initialized HANDLE output slot.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut handle) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: OpenProcessToken succeeded, transferring a new open token handle
        // closable by CloseHandle. OwnedHandle takes sole ownership exactly once.
        let token = unsafe { OwnedHandle::from_raw_handle(handle) };
        let mut bytes = 0;
        // SAFETY: the token remains open; a null buffer with length zero is the
        // documented size query, and `bytes` is a writable DWORD output slot.
        unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                ptr::null_mut(),
                0,
                &raw mut bytes,
            )
        };
        let length = usize::try_from(bytes).map_err(|_| invalid_security())?;
        if !(size_of::<TOKEN_USER>()..=4096).contains(&length) {
            return Err(invalid_security());
        }
        let mut buffer = vec![0usize; length.div_ceil(size_of::<usize>())];
        // SAFETY: usize storage has TOKEN_USER alignment (pointer/DWORD members).
        // The live initialized allocation covers at least `bytes` writable bytes.
        // No reference to its contents exists during this call. TokenUser's success
        // contract writes a TOKEN_USER and its SID within this supplied buffer.
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                buffer.as_mut_ptr().cast(),
                bytes,
                &raw mut bytes,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(buffer))
    }

    fn sid(&self) -> PSID {
        // SAFETY: current() returns only after GetTokenInformation successfully
        // wrote TokenUser into the usize-aligned, sufficiently large allocation.
        // Its initialized TOKEN_USER is repr(C); reading this Copy field neither
        // moves nor invalidates the owned buffer, whose allocation never resizes.
        unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }
}

pub(super) struct Security {
    descriptor: SECURITY_DESCRIPTOR,
    // Absolute descriptors borrow this heap ACL and the SID in User's heap buffer.
    _acl: LocalMemory,
    user: User,
}

impl Security {
    pub(super) fn new() -> io::Result<Self> {
        let user = User::current()?;
        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_ALL_ACCESS,
            grfAccessMode: SET_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: ptr::null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: user.sid().cast(),
            },
        };
        let mut acl = ptr::null_mut();
        // SAFETY: one initialized EXPLICIT_ACCESS_W names the initialized SID
        // in `user`, which remains alive. Null old ACL starts a new ACL; `acl`
        // is an exclusive output slot. SET_ACCESS/NO_INHERITANCE add one user ACE.
        let status = unsafe { SetEntriesInAclW(1, &raw const entry, ptr::null(), &raw mut acl) };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status.cast_signed()));
        }
        let acl = LocalMemory(acl.cast());
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let raw = (&raw mut descriptor).cast();
        // SAFETY: `descriptor` is initialized, aligned writable storage of the
        // exact Win32 repr(C) type. Initialization precedes every setter. The
        // initialized ACL and SID stay in owned heap allocations while borrowed
        // by this absolute descriptor; moving Security cannot move either heap.
        if unsafe {
            InitializeSecurityDescriptor(raw, SECURITY_DESCRIPTOR_REVISION) == 0
                || SetSecurityDescriptorOwner(raw, user.sid(), 0) == 0
                || SetSecurityDescriptorDacl(raw, 1, acl.0.cast(), 0) == 0
                || SetSecurityDescriptorControl(raw, SE_DACL_PROTECTED, SE_DACL_PROTECTED) == 0
        } {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            descriptor,
            _acl: acl,
            user,
        })
    }

    // The returned pointer is used only synchronously while this Security lives.
    pub(super) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).expect("Win32 type size"),
            lpSecurityDescriptor: (&raw const self.descriptor).cast_mut().cast(),
            bInheritHandle: 0,
        }
    }

    pub(super) fn verify(&self, file: &File) -> io::Result<()> {
        let mut owner = ptr::null_mut();
        let mut acl = ptr::null_mut();
        let mut descriptor = ptr::null_mut();
        // SAFETY: file keeps a live handle with READ_CONTROL. The three outputs
        // are separate initialized pointer slots; owner/DACL flags request both.
        // The required descriptor output owns their backing allocation on success.
        let status = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut owner,
                ptr::null_mut(),
                &raw mut acl,
                ptr::null_mut(),
                &raw mut descriptor,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status.cast_signed()));
        }
        let descriptor = LocalMemory(descriptor);
        if owner.is_null() || acl.is_null() || descriptor.0.is_null() {
            return Err(invalid_security());
        }
        let mut control = 0;
        let mut revision = 0;
        let mut information = ACL_SIZE_INFORMATION::default();
        // SAFETY: GetSecurityInfo success supplies an initialized descriptor and
        // pointers to its requested owner and ACL, alive in `descriptor`. User's
        // SID remains initialized/alive. Output structures are exact initialized,
        // aligned Win32 types, exclusively writable during these calls.
        let valid = unsafe {
            IsValidSid(owner) != 0
                && EqualSid(owner, self.user.sid()) != 0
                && IsValidAcl(acl) != 0
                && GetSecurityDescriptorControl(descriptor.0, &raw mut control, &raw mut revision)
                    != 0
                && GetAclInformation(
                    acl,
                    (&raw mut information).cast(),
                    u32::try_from(size_of_val(&information)).expect("Win32 type size"),
                    AclSizeInformation,
                ) != 0
        };
        if !valid
            || control & (SE_DACL_PRESENT | SE_DACL_PROTECTED)
                != SE_DACL_PRESENT | SE_DACL_PROTECTED
            || information.AceCount != 1
        {
            return Err(invalid_security());
        }
        let mut ace = ptr::null_mut();
        // SAFETY: the validated, owned ACL has exactly one ACE. GetAce index zero
        // writes a pointer into that ACL; the descriptor allocation stays alive.
        if unsafe { GetAce(acl, 0, &raw mut ace) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: IsValidAcl and GetAce success guarantee a fully initialized,
        // aligned ACE_HEADER. Reading a Copy header does not create a reference.
        let header = unsafe {
            ace.cast::<windows_sys::Win32::Security::ACE_HEADER>()
                .read()
        };
        if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE
            || header.AceFlags != 0
            || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
        {
            return Err(invalid_security());
        }
        let offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
        let available = usize::from(header.AceSize).saturating_sub(offset);
        if available < 8 {
            return Err(invalid_security());
        }
        // SAFETY: GetAce returned an ACE within the live owned ACL; its checked
        // size includes the full 8-byte SID header beginning at SidStart. Thus
        // offset and the header's SubAuthorityCount byte at offset+1 are in bounds.
        let (sid, count) = unsafe {
            let sid = ace.cast::<u8>().add(offset);
            (sid.cast::<c_void>(), sid.add(1).read())
        };
        if u32::from(count) > SID_MAX_SUB_AUTHORITIES || 8 + 4 * usize::from(count) > available {
            return Err(invalid_security());
        }
        // SAFETY: the allow ACE has the checked repr(C) prefix and alignment.
        // Its SID header plus every SubAuthority are inside AceSize, with a
        // bounded count. IsValidSid can inspect that complete extent. Only its
        // success admits GetLengthSid and EqualSid, whose other SID is the live
        // valid TokenUser SID. The descriptor allocation is still owned here.
        let valid = unsafe {
            let allowed = ace.cast::<ACCESS_ALLOWED_ACE>();
            (*allowed).Mask == FILE_ALL_ACCESS
                && IsValidSid(sid) != 0
                && usize::try_from(GetLengthSid(sid)).is_ok_and(|length| length <= available)
                && EqualSid(sid, self.user.sid()) != 0
        };
        if !valid {
            return Err(invalid_security());
        }
        Ok(())
    }
}

fn invalid_security() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "private staging security validation failed",
    )
}

#[cfg(test)]
mod tests;
