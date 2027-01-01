use super::*;

#[test]
fn rejects_paths_streams_devices_and_ambiguous_windows_names_before_staging() {
    for name in [
        "",
        ".",
        "..",
        "../secrets",
        "dir/secrets",
        "dir\\secrets",
        "c:secrets",
        "secrets:stream",
        "secrets.",
        "secrets ",
        "CON",
        "con",
        "con.json",
        "nul.bin",
        "aux.env",
        "prn",
        "com1.toml",
        "lpt9.ini",
        "sécrets.json",
        "secrets\0.json",
    ] {
        assert_eq!(
            TemporaryFile::new(name, b"private").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert_eq!(
        TemporaryFile::new(&"s".repeat(129), b"private")
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[cfg(any(unix, windows))]
#[test]
fn stages_exact_bytes_and_checks_removal_of_the_complete_directory() -> io::Result<()> {
    let plain = b"private\0binary\xff\n";
    let staged = TemporaryFile::new("secrets.bin", plain)?;
    let path = staged.path().to_owned();
    let directory = path.parent().expect("private directory").to_owned();
    assert_eq!(std::fs::read(&path)?, plain);
    assert!(path.is_file());
    assert!(!std::fs::symlink_metadata(&path)?.file_type().is_symlink());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&directory)?.permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&path)?.permissions().mode() & 0o777,
            0o600
        );
    }
    // A trusted command may create companion files; cleanup owns the directory.
    std::fs::write(directory.join("companion"), b"private-copy")?;
    staged.close()?;
    assert!(!path.exists());
    assert!(!directory.exists());
    Ok(())
}

#[cfg(any(unix, windows))]
#[test]
fn dropped_guard_removes_plaintext_before_returning() -> io::Result<()> {
    let path = {
        let staged = TemporaryFile::new("secrets.json", b"private")?;
        staged.path().to_owned()
    };
    assert!(!path.exists());
    assert!(!path.parent().expect("private directory").exists());
    Ok(())
}
