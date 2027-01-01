//! Creation-time DACLs; existing objects are never adopted or made private later.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _};
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, GetVolumeInformationByHandleW, OPEN_EXISTING, READ_CONTROL,
};
use windows_sys::Win32::System::SystemServices::FILE_PERSISTENT_ACLS;

mod security;
use security::Security;

pub(super) struct Directory {
    path: PathBuf,
    // Denying delete sharing holds this directory in place until cleanup.
    handle: Option<File>,
    removed: bool,
}

impl Directory {
    pub(super) fn new() -> io::Result<Self> {
        for _ in 0..32 {
            let path = std::env::temp_dir().join(format!("rs-pass-exec-{}", uuid::Uuid::new_v4()));
            match Self::create(&path) {
                Ok(directory) => return Ok(directory),
                Err(error) if error.raw_os_error() == Some(ERROR_ALREADY_EXISTS.cast_signed()) => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "private staging name unavailable",
        ))
    }

    pub(super) fn create(path: &Path) -> io::Result<Self> {
        let name = path.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "staging needs a directory name",
            )
        })?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let path = parent.canonicalize()?.join(name);
        let security = Security::new()?;
        let wide = wide_path(&path)?;
        let attributes = security.attributes();
        // SAFETY: `wide` is a live NUL-terminated UTF-16 path; `attributes`
        // points into `security`, whose initialized descriptor, ACL and SID
        // remain alive through this synchronous call. No handle is inherited.
        if unsafe { CreateDirectoryW(wide.as_ptr(), &raw const attributes) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut directory = Self {
            path,
            handle: None,
            removed: false,
        };
        let handle = open_directory(&directory.path)?;
        validate_object(&handle, true, &security)?;
        directory.handle = Some(handle);
        Ok(directory)
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn create_file(&self, name: &str) -> io::Result<File> {
        let security = Security::new()?;
        let attributes = security.attributes();
        let wide = wide_path(&self.path().join(name))?;
        // SAFETY: live NUL-terminated path and initialized creation attributes.
        // The descriptor/ACL/SID remain alive throughout the call. CREATE_NEW
        // refuses existing objects, null template is allowed, no handle inherits.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_WRITE | READ_CONTROL | FILE_READ_ATTRIBUTES,
                0,
                &raw const attributes,
                CREATE_NEW,
                FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        let file = own_file(handle)?;
        // No caller can write plaintext until actual object security is verified.
        validate_object(&file, false, &security)?;
        Ok(file)
    }

    pub(super) fn read_file(&self, name: &str) -> io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .access_mode(FILE_GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(self.path().join(name))?;
        validate_object(&file, false, &Security::new()?)?;
        Ok(file)
    }

    pub(super) fn close(mut self) -> io::Result<()> {
        self.cleanup()
    }

    fn cleanup(&mut self) -> io::Result<()> {
        self.handle.take();
        if !self.removed {
            std::fs::remove_dir_all(&self.path)?;
            self.removed = true;
        }
        Ok(())
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
    let mut wide: Vec<_> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid staging path",
        ));
    }
    wide.push(0);
    Ok(wide)
}

fn open_directory(path: &Path) -> io::Result<File> {
    let wide = wide_path(path)?;
    // SAFETY: live NUL-terminated path; null optional security/template values
    // are valid for OPEN_EXISTING. BACKUP_SEMANTICS opens a directory, and
    // OPEN_REPARSE_POINT lets validation reject a substituted junction itself.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            // Metadata access alone does not participate in delete sharing checks.
            FILE_LIST_DIRECTORY | READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    own_file(handle)
}

fn own_file(handle: HANDLE) -> io::Result<File> {
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: only CreateFileW results reach this function; failure was rejected.
    // This is a new owned, open file/directory handle closable with CloseHandle.
    // No other owner is created and the raw handle is never closed separately.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn validate_object(file: &File, directory: bool, security: &Security) -> io::Result<()> {
    let metadata = file.metadata()?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (directory && !metadata.is_dir())
        || (!directory && !metadata.is_file())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe staging object",
        ));
    }
    let mut flags = 0;
    // SAFETY: `file` keeps its handle open throughout this synchronous call.
    // `flags` is a distinct initialized writable DWORD; all omitted outputs are
    // documented optional null pointers with zero associated buffer lengths.
    if unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut flags,
            std::ptr::null_mut(),
            0,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    require_persistent_acls(flags)?;
    security.verify(file)
}

fn require_persistent_acls(flags: u32) -> io::Result<()> {
    if flags & FILE_PERSISTENT_ACLS == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "persistent ACLs required",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
