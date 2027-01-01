use std::fs::{File, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

pub(super) struct Directory(tempfile::TempDir);

impl Directory {
    pub(super) fn new() -> io::Result<Self> {
        tempfile::Builder::new()
            .prefix("rs-pass-exec-")
            .permissions(Permissions::from_mode(0o700))
            .tempdir()
            .map(Self)
    }

    pub(super) fn path(&self) -> &Path {
        self.0.path()
    }

    pub(super) fn create_file(&self, name: &str) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.path().join(name))
    }

    pub(super) fn close(self) -> io::Result<()> {
        self.0.close()
    }
}
