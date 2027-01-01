//! Archive of a reviewed diagnostic snapshot, without additional device data.

use std::io::{self, Seek, Write};

use zip::write::SimpleFileOptions;

/// Writes exactly `reviewed` into the archive's sole member, `report.txt`.
///
/// No report is collected and no files are read. Metadata is fixed so saving cannot
/// add device paths, source filenames or the current time to the reviewed snapshot.
///
/// # Errors
///
/// Returns an error if writing or finalizing the ZIP fails. The caller owns creation,
/// permissions and cleanup of any output file.
pub fn write<W: Write + Seek>(writer: W, reviewed: &str) -> io::Result<W> {
    let mut archive = zip::ZipWriter::new(writer);
    let options = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .last_modified_time(zip::DateTime::default())
        .system(zip::System::Unix)
        .unix_permissions(0o600);
    archive.start_file("report.txt", options)?;
    archive.write_all(reviewed.as_bytes())?;
    Ok(archive.finish()?)
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, ErrorKind, Read as _, SeekFrom};

    use proptest::prelude::*;

    use super::*;

    proptest! {
        #[test]
        fn archive_contains_only_the_reviewed_snapshot(suffix in ".{0,1024}") {
            let reviewed = format!(
                "rs-pass diagnostic report\napp: rs-pass desktop 0.1.0\n\
                 == rs-pass-app.test.log ==\nsafe diagnostic event\n\
                 extension 1: Firefox 1.2\nMOB-KEYCHAIN-KC--34018\nОтчёт\n{suffix}"
            );
            let bytes = write(Cursor::new(Vec::new()), &reviewed)?.into_inner();
            prop_assert_eq!(
                &bytes,
                &write(Cursor::new(Vec::new()), &reviewed)?.into_inner()
            );
            let mut archive = zip::ZipArchive::new(Cursor::new(bytes))?;
            prop_assert_eq!(archive.len(), 1);
            prop_assert!(archive.comment().is_empty());
            let mut entry = archive.by_index(0)?;
            prop_assert_eq!(entry.name()?, "report.txt");
            prop_assert_eq!(entry.enclosed_name(), Some(std::path::PathBuf::from("report.txt")));
            prop_assert_eq!(entry.last_modified(), Some(zip::DateTime::default()));
            prop_assert_eq!(entry.unix_mode().map(|mode| mode & 0o777), Some(0o600));
            prop_assert!(entry.comment().is_empty());
            prop_assert!(!entry.encrypted());
            let mut actual = String::new();
            entry.read_to_string(&mut actual)?;
            prop_assert_eq!(actual, reviewed);
        }
    }

    #[derive(Debug, Default)]
    struct FailingOutput {
        bytes: Cursor<Vec<u8>>,
        failed: bool,
    }

    impl Write for FailingOutput {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if !self.failed && bytes.starts_with(b"PK\x01\x02") {
                self.failed = true;
                return Err(io::Error::from(ErrorKind::StorageFull));
            }
            self.bytes.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.bytes.flush()
        }
    }

    impl Seek for FailingOutput {
        fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
            self.bytes.seek(position)
        }
    }

    #[test]
    fn a_failed_archive_finalization_is_not_reported_as_success() {
        let error = write(FailingOutput::default(), "reviewed text").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::StorageFull);
    }
}
