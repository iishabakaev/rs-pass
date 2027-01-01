use std::fs::File;
use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tauri::Runtime;

use super::{Error, Mobile, adopt_document_fd};

#[derive(Serialize)]
struct Args<'a> {
    operation: &'a str,
    path: &'a str,
    token: Option<&'a str>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Reply {
    name: Option<String>,
    names: Option<Vec<String>>,
    token: Option<String>,
    fd: Option<i32>,
    missing: bool,
    denied: bool,
}

impl<R: Runtime> Mobile<R> {
    /// Pick and persist access to a writable Android document tree. Cancellation returns `None`.
    ///
    /// # Errors
    /// The picker or provider refused access.
    pub async fn pick_sync_folder(&self) -> Result<Option<PathBuf>, Error> {
        #[derive(Deserialize)]
        struct Choice {
            path: Option<PathBuf>,
        }
        let result: Choice = self.0.run_mobile_plugin_async("syncFolderPick", ()).await?;
        Ok(result.path)
    }

    /// Document display name, for use in UI.
    ///
    /// # Errors
    /// The provider refused access.
    pub fn sync_folder_name(&self, path: &str) -> io::Result<String> {
        self.sync_folder_io(path, "name", None)?
            .name
            .ok_or(io::ErrorKind::InvalidData.into())
    }

    /// List a granted directory's immediate children of the requested kind.
    ///
    /// # Errors
    /// The provider refused access.
    pub fn sync_folder_children(&self, path: &str, directories: bool) -> io::Result<Vec<String>> {
        let operation = if directories { "directories" } else { "files" };
        self.sync_folder_io(path, operation, None)?
            .names
            .ok_or(io::ErrorKind::InvalidData.into())
    }

    /// Ensure a directory exists under the grant.
    ///
    /// # Errors
    /// The provider refused access.
    pub fn sync_folder_mkdir(&self, path: &str) -> io::Result<()> {
        self.sync_folder_io(path, "mkdir", None).map(drop)
    }

    /// Open an existing file for reading, or open/create an own log in read-write mode.
    ///
    /// # Errors
    /// The provider refused access or the document was missing.
    pub fn sync_folder_open(&self, path: &str, log: bool) -> io::Result<File> {
        let operation = if log { "log" } else { "read" };
        let io = self.sync_folder_io(path, operation, None)?;
        adopt_document_fd(io.fd.ok_or(io::ErrorKind::InvalidData)?)
    }

    /// Create a private staging document and return its publication token.
    ///
    /// # Errors
    /// The provider refused access.
    pub fn sync_folder_stage(&self, path: &str) -> io::Result<(File, String)> {
        self.sync_folder_stage_document(path, "stage")
    }

    /// Stage a compacted device log without replacing the readable generation.
    ///
    /// # Errors
    /// The provider refused access.
    pub fn sync_folder_stage_log(&self, path: &str) -> io::Result<(File, String)> {
        self.sync_folder_stage_document(path, "stageLog")
    }

    fn sync_folder_stage_document(
        &self,
        path: &str,
        operation: &str,
    ) -> io::Result<(File, String)> {
        let io = self.sync_folder_io(path, operation, None)?;
        let file = adopt_document_fd(io.fd.ok_or(io::ErrorKind::InvalidData)?)?;
        let token = io.token.ok_or(io::ErrorKind::InvalidData)?;
        Ok((file, token))
    }

    /// Publish the staged join document for this attempt.
    ///
    /// # Errors
    /// The previous file changed or the provider refused access.
    pub fn sync_folder_publish(&self, path: &str, token: &str) -> io::Result<()> {
        self.sync_folder_io(path, "publish", Some(token)).map(drop)
    }

    /// Remove the staging document belonging to an abandoned write.
    ///
    /// # Errors
    /// The provider refused access.
    pub fn sync_folder_discard(&self, path: &str, token: &str) -> io::Result<()> {
        self.sync_folder_io(path, "discard", Some(token)).map(drop)
    }

    /// Commit a staged compacted log against the provider's saved original fingerprint.
    ///
    /// # Errors
    /// The previous log changed or the provider refused access.
    pub fn sync_folder_publish_log(&self, path: &str, token: &str) -> io::Result<()> {
        self.sync_folder_io(path, "publishLog", Some(token))
            .map(drop)
    }

    /// Discard this attempt's unpublished log generation.
    ///
    /// # Errors
    /// The provider refused access.
    pub fn sync_folder_discard_log(&self, path: &str, token: &str) -> io::Result<()> {
        self.sync_folder_io(path, "discardLog", Some(token))
            .map(drop)
    }

    fn sync_folder_io(
        &self,
        path: &str,
        operation: &str,
        token: Option<&str>,
    ) -> io::Result<Reply> {
        let reply: Reply = self
            .call(
                "syncFolderIo",
                Args {
                    operation,
                    path,
                    token,
                },
            )
            .map_err(|_| io::Error::other("sync folder unavailable"))?;
        if reply.missing {
            return Err(io::ErrorKind::NotFound.into());
        }
        if reply.denied {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(reply)
    }
}
