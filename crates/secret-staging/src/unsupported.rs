use std::fs::File;
use std::io;
use std::path::Path;

pub(super) struct Directory;

impl Directory {
    pub(super) fn new() -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "private staging unavailable",
        ))
    }

    pub(super) fn path(&self) -> &Path {
        Path::new("")
    }

    pub(super) fn create_file(&self, _name: &str) -> io::Result<File> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "private staging unavailable",
        ))
    }

    pub(super) fn close(self) -> io::Result<()> {
        Ok(())
    }
}
