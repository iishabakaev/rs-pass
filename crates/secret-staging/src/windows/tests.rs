use std::fs::{File, OpenOptions};

use super::*;
use crate::{SnapshotDirectory, TemporaryFile};

#[test]
fn actual_file_and_directory_keep_only_current_user_access_without_inheritance() -> io::Result<()> {
    let staged = TemporaryFile::new("secrets.json", b"private")?;
    let security = Security::new()?;
    security.verify(&File::open(staged.path())?)?;
    let directory = open_directory(staged.path().parent().expect("private directory"))?;
    security.verify(&directory)?;
    drop(directory);
    staged.close()
}

#[test]
fn held_directory_refuses_rename_and_exclusive_creation_preserves_existing_contents()
-> io::Result<()> {
    let directory = Directory::new()?;
    let path = directory.path().join("secrets.bin");
    let file = directory.create_file("secrets.bin")?;
    drop(file);
    std::fs::write(&path, b"private")?;
    assert_eq!(
        directory.create_file("secrets.bin").unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(std::fs::read(&path)?, b"private");
    assert!(std::fs::rename(directory.path(), directory.path().with_extension("moved")).is_err());
    directory.close()
}

#[test]
fn locked_plaintext_reports_cleanup_failure_and_can_be_removed_after_unlock() -> io::Result<()> {
    let staged = TemporaryFile::new("secrets.bin", b"private")?;
    let path = staged.path().to_owned();
    let locked = OpenOptions::new().read(true).share_mode(0).open(&path)?;
    assert!(staged.close().is_err());
    assert!(path.exists());
    drop(locked);
    std::fs::remove_dir_all(path.parent().expect("private directory"))
}

#[test]
fn filesystem_without_enforced_persistent_acls_is_refused() {
    assert_eq!(
        require_persistent_acls(0).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
}

#[test]
fn snapshots_replace_complete_private_files_and_keep_unchanged_identity() -> io::Result<()> {
    use std::io::Read as _;

    let parent = Directory::new()?;
    let path = parent.path().join("output");
    let snapshot = SnapshotDirectory::create(&path, "secrets.json")?;
    let security = Security::new()?;
    let directory = open_directory(&path)?;
    security.verify(&directory)?;
    drop(directory);
    let plain = b"first private snapshot";
    assert!(snapshot.publish(plain)?);
    let mut previous = File::open(path.join("secrets.json"))?;
    security.verify(&previous)?;
    let identity = file_identity(&previous)?;
    assert!(!snapshot.publish(plain)?);
    assert_eq!(
        file_identity(&File::open(path.join("secrets.json"))?)?,
        identity
    );
    assert!(snapshot.publish(b"second private snapshot")?);
    let current = File::open(path.join("secrets.json"))?;
    security.verify(&current)?;
    assert_ne!(file_identity(&current)?, identity);
    let mut old = Vec::new();
    previous.read_to_end(&mut old)?;
    assert_eq!(old, plain);
    assert_eq!(
        std::fs::read(path.join("secrets.json"))?,
        b"second private snapshot"
    );
    drop((previous, current));
    snapshot.close()?;
    assert!(!path.exists());
    parent.close()
}

#[test]
fn snapshots_never_adopt_existing_output_and_reject_invalid_names_before_creation() -> io::Result<()>
{
    let parent = Directory::new()?;
    let existing = parent.path().join("existing");
    std::fs::create_dir(&existing)?;
    let survivor = existing.join("keep");
    std::fs::write(&survivor, b"unrelated")?;
    assert!(SnapshotDirectory::create(&existing, "secrets.json").is_err());
    assert_eq!(std::fs::read(&survivor)?, b"unrelated");
    let path = parent.path().join("new");
    for name in ["../escape", "secrets:stream", "con.json", "secrets."] {
        assert_eq!(
            SnapshotDirectory::create(&path, name).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(!path.exists());
    }
    let existing_file = parent.path().join("file");
    std::fs::write(&existing_file, b"unrelated")?;
    assert!(SnapshotDirectory::create(&existing_file, "secrets.json").is_err());
    assert_eq!(std::fs::read(existing_file)?, b"unrelated");
    parent.close()
}

#[test]
fn locked_snapshot_refuses_replacement_without_partial_output_and_reports_cleanup() -> io::Result<()>
{
    let parent = Directory::new()?;
    let path = parent.path().join("output");
    let snapshot = SnapshotDirectory::create(&path, "secrets.bin")?;
    assert!(snapshot.publish(b"first")?);
    let file = path.join("secrets.bin");
    let locked = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&file)?;
    assert!(snapshot.publish(b"replacement").is_err());
    assert_eq!(std::fs::read(&file)?, b"first");
    assert_eq!(std::fs::read_dir(&path)?.count(), 1);
    assert!(snapshot.close().is_err());
    assert_eq!(std::fs::read(&file)?, b"first");
    drop(locked);
    std::fs::remove_dir_all(path)?;
    parent.close()
}

#[test]
fn invalid_or_oversized_existing_snapshot_is_never_replaced() -> io::Result<()> {
    let parent = Directory::new()?;
    let path = parent.path().join("output");
    let snapshot = SnapshotDirectory::create(&path, "secrets.json")?;
    let file = path.join("secrets.json");
    std::fs::create_dir(&file)?;
    assert!(snapshot.publish(b"private").is_err());
    assert!(file.is_dir());
    std::fs::remove_dir(&file)?;
    assert!(snapshot.publish(b"first")?);
    let oversized = vec![b'a'; 16 * 1024 * 1024 + 1];
    assert_eq!(
        snapshot.publish(&oversized).unwrap_err().kind(),
        io::ErrorKind::FileTooLarge
    );
    assert_eq!(std::fs::read(&file)?, b"first");
    std::fs::write(&file, &oversized)?;
    assert_eq!(
        snapshot.publish(b"second").unwrap_err().kind(),
        io::ErrorKind::FileTooLarge
    );
    assert_eq!(std::fs::metadata(&file)?.len(), oversized.len() as u64);
    snapshot.close()?;
    parent.close()
}

fn file_identity(file: &File) -> io::Result<(u32, u32, u32)> {
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: file keeps an open filesystem handle alive through this synchronous
    // call. info is a distinct initialized, aligned writable structure of the
    // required type; the API writes no data outside that structure.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}
