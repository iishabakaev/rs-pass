use super::*;
use secrecy::SecretString;

struct Fault;

impl Read for Fault {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("copy interrupted"))
    }
}

#[test]
fn interrupted_copy_and_failed_install_preserve_the_live_and_unrelated_files() -> Result<()> {
    let dir = tempfile::tempdir().map_err(io_error("create test directory"))?;
    let path = dir.path().join("live");
    let kept = before_restore(&path);
    let password = SecretString::from("test");
    let (vault, kit) = Vault::create_for_tests(&path, &password)?;
    let id = vault.id();
    drop(vault);
    let original = fs::read(&path).map_err(io_error("read original"))?;

    fs::write(&kept, b"unrelated").map_err(io_error("create occupied name"))?;
    let interrupted = original.as_slice().chain(Fault);
    assert!(matches!(stage(interrupted, &path), Err(Error::Io { .. })));
    let staged = stage(original.as_slice(), &path)?;
    assert_eq!(staged.path().parent(), path.parent());
    assert!(matches!(replace(staged, &path), Err(Error::Exists(p)) if p == kept));
    assert_eq!(
        fs::read(&kept).map_err(io_error("read occupied name"))?,
        b"unrelated"
    );
    fs::remove_file(&kept).map_err(io_error("free test name"))?;

    let staged = stage(original.as_slice(), &path)?;
    fs::remove_file(staged.path()).map_err(io_error("interrupt install"))?;
    assert!(matches!(
        replace(staged, &path),
        Err(Error::Io {
            op: "replace the current vault file",
            ..
        })
    ));
    assert!(!kept.exists());
    assert_eq!(
        fs::read_dir(dir.path())
            .map_err(io_error("list files"))?
            .count(),
        1
    );
    assert_eq!(
        fs::read(&path).map_err(io_error("read live file"))?,
        original
    );
    assert_eq!(Vault::unlock(&path, &password, &kit.secret_key)?.id(), id);
    Ok(())
}

#[test]
fn a_failed_commit_leaves_no_restore_flags_and_retry_accepts_an_opaque_server_marker() -> Result<()>
{
    let dir = tempfile::tempdir().map_err(io_error("create test directory"))?;
    let path = dir.path().join("staged");
    let (mut vault, _) = Vault::create_for_tests(&path, &SecretString::from("test"))?;
    let store = &mut vault.store;
    set_meta(store.conn(), crate::sync::SERVER, &true)?;
    store.conn().busy_timeout(std::time::Duration::ZERO)?;
    let reader = rusqlite::Connection::open(&path)?;
    reader.execute_batch("BEGIN; SELECT count(*) FROM meta")?;
    assert!(matches!(mark_restored(store), Err(Error::Storage(_))));
    assert!(store.conn().is_autocommit());
    assert_eq!(store.meta::<bool>(HOTP_BACKUP)?, None);
    assert_eq!(store.meta::<u8>(history::RECOVERY)?, None);
    assert_eq!(store.meta::<bool>(RESTORED)?, None);
    drop(reader);
    mark_restored(store)?;
    assert_eq!(vault.restore_pending()?, [SyncMethod::Server]);
    Ok(())
}

#[test]
fn failed_staged_check_does_not_take_a_previous_archive_for_a_missing_vault() -> Result<()> {
    let dir = tempfile::tempdir().map_err(io_error("create test directory"))?;
    let source = dir.path().join("backup");
    let path = dir.path().join("missing");
    let kept = before_restore(&path);
    let password = SecretString::from("test");
    let (vault, _) = Vault::create_for_tests(&source, &password)?;
    drop(vault);
    fs::write(&kept, b"unrelated").map_err(io_error("occupy name"))?;
    let before = fs::read(&source).map_err(io_error("read source"))?;
    let failed = restore_file(&source, &path, |copy| {
        assert_ne!(copy.path, path);
        assert_eq!(
            Store::open(&copy.path)?.meta::<bool>(HOTP_BACKUP)?,
            Some(true)
        );
        Err(Error::Format)
    });
    assert!(matches!(failed, Err(Error::Format)));
    assert!(!path.exists());
    let (other, _) = Vault::create_for_tests(&dir.path().join("other"), &password)?;
    let actual = Vault::peek(&source)?.restore_with_key(&path, other.kek());
    assert!(matches!(actual, Err(Error::Unlock)));
    assert!(!path.exists());
    assert_eq!(restore(&source, &path)?.path, path);
    assert_eq!(fs::read(&source).map_err(io_error("read backup"))?, before);
    assert_eq!(
        fs::read(&kept).map_err(io_error("read occupied name"))?,
        b"unrelated"
    );
    Ok(())
}
