use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt as _;

use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC};

use super::*;
use crate::TemporaryFile;

#[test]
fn changed_broader_extra_and_unprotected_acls_are_refused() -> io::Result<()> {
    let staged = TemporaryFile::new("secrets.json", b"private")?;
    let file = OpenOptions::new()
        .read(true)
        .access_mode(READ_CONTROL | WRITE_DAC)
        .open(staged.path())?;
    let security = Security::new()?;
    for sddl in ["D:P(A;;FA;;;WD)", "D:P(A;;FA;;;WD)(A;;FR;;;AU)"] {
        replace_acl(&file, sddl)?;
        assert_eq!(
            security.verify(&file).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    // Restore the exact user-only ACL but allow inheritance: protection itself
    // is required even when this parent currently has no inheritable entries.
    // SAFETY: file has WRITE_DAC, and Security owns the initialized ACL for this
    // complete synchronous call. Null owner/group/SACL are omitted by the flags.
    let status = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            security.descriptor.Dacl,
            ptr::null(),
        )
    };
    assert_eq!(status, ERROR_SUCCESS);
    assert_eq!(
        security.verify(&file).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    drop(file);
    staged.close()
}

fn replace_acl(file: &File, sddl: &str) -> io::Result<()> {
    let wide: Vec<_> = sddl.encode_utf16().chain(Some(0)).collect();
    let mut descriptor = ptr::null_mut();
    // SAFETY: the live string is NUL-terminated. descriptor is an exclusive output
    // slot, and the optional size output is null. Success returns LocalFree memory.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SECURITY_DESCRIPTOR_REVISION,
            &raw mut descriptor,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let descriptor = LocalMemory(descriptor);
    let mut present = 0;
    let mut defaulted = 0;
    let mut acl = ptr::null_mut();
    // SAFETY: successful conversion initialized the descriptor; its LocalMemory
    // owner stays alive. All three output slots are distinct initialized values.
    if unsafe {
        GetSecurityDescriptorDacl(
            descriptor.0,
            &raw mut present,
            &raw mut acl,
            &raw mut defaulted,
        )
    } == 0
        || present == 0
        || acl.is_null()
    {
        return Err(invalid_security());
    }
    // SAFETY: file holds WRITE_DAC; acl points into the live converted descriptor.
    // Null owner/group/SACL are excluded by flags. The API copies ACL data before
    // returning, so descriptor may be freed after this synchronous setter returns.
    let status = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            acl,
            ptr::null(),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status.cast_signed()));
    }
    Ok(())
}

#[test]
fn snapshot_refresh_refuses_a_broadened_acl_even_for_unchanged_bytes() -> io::Result<()> {
    let parent = crate::windows::Directory::new()?;
    let path = parent.path().join("output");
    let snapshot = crate::SnapshotDirectory::create(&path, "secrets.json")?;
    assert!(snapshot.publish(b"private")?);
    let file = OpenOptions::new()
        .read(true)
        .access_mode(READ_CONTROL | WRITE_DAC)
        .open(path.join("secrets.json"))?;
    replace_acl(&file, "D:P(A;;FA;;;WD)")?;
    assert_eq!(
        snapshot.publish(b"private").unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        snapshot.publish(b"replacement").unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(std::fs::read(path.join("secrets.json"))?, b"private");
    drop(file);
    snapshot.close()?;
    parent.close()
}
