use super::*;

#[test]
fn successful_delivery_and_child_exit_require_successful_directory_cleanup() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source.bin");
    let encrypted = seal(&s, id, b"private", Format::Binary)?;
    std::fs::write(&source, &encrypted).expect("source");
    let command = script(
        dir.path(),
        "set -eu\nprintf '%s' \"$1\" > path\ncat \"$1\" > /dev/null\nprivate_dir=${1%/*}\nrmdir \"$private_dir\"\nprintf replacement > \"$private_dir\"\n",
        &["{}".to_owned()],
    );
    let result = run(
        &execution(&command, Format::Binary, &source, dir.path()),
        &s,
        id,
        s.generation(),
    );
    let path = PathBuf::from(std::fs::read_to_string(dir.path().join("path")).expect("path"));
    let replacement = path.parent().expect("private directory");
    let content = std::fs::read(replacement);
    let removed = std::fs::remove_file(replacement);
    removed.expect("remove test-created leftover before assertions");
    assert_eq!(content.expect("replacement"), b"replacement");
    let error = result.unwrap_err();
    assert_eq!(error.code, ErrorCode::Internal);
    let serialized = serde_json::to_string(&error).expect("safe error");
    assert!(!serialized.contains("private"));
    assert!(!serialized.contains(&path.display().to_string()));
    assert_eq!(std::fs::read(&source).expect("unchanged source"), encrypted);
    Ok(())
}

#[test]
fn empty_binary_stream_accepts_a_reader_that_closes_without_reading() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source.bin");
    std::fs::write(&source, seal(&s, id, b"", Format::Binary)?).expect("source");
    let command = script(
        dir.path(),
        "set -eu\nprintf '%s' \"$1\" > path\nexec 3< \"$1\"\nexec 3<&-\nexit 0\n",
        &["{}".to_owned()],
    );
    run(
        &execution(&command, Format::Binary, &source, dir.path()),
        &s,
        id,
        s.generation(),
    )?;
    assert_removed(&PathBuf::from(
        std::fs::read_to_string(dir.path().join("path")).expect("path"),
    ));
    Ok(())
}

#[test]
fn command_exit_without_open_or_after_short_read_never_reports_success() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source.bin");
    std::fs::write(
        &source,
        seal(&s, id, &vec![b'p'; 2 * 1024 * 1024], Format::Binary)?,
    )
    .expect("source");
    for body in [
        "printf '%s' \"$1\" > path\nexit 0\n",
        "printf '%s' \"$1\" > path\ndd bs=1 count=1 < \"$1\" > /dev/null 2>/dev/null\nexit 0\n",
        "printf '%s' \"$1\" > path\nexit 7\n",
        "printf '%s' \"$1\" > path\nkill -TERM \"$$\"\n",
    ] {
        let command = script(dir.path(), body, &["{}".to_owned()]);
        let error = run_timed(
            &execution(&command, Format::Binary, &source, dir.path()),
            &s,
            id,
            s.generation(),
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::SecretFileFailed);
        assert_removed(&PathBuf::from(
            std::fs::read_to_string(dir.path().join("path")).expect("path"),
        ));
    }
    Ok(())
}

#[test]
fn unopened_and_undrained_pipes_time_out_and_reap_the_direct_child() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source.bin");
    std::fs::write(
        &source,
        seal(&s, id, &vec![b'p'; 2 * 1024 * 1024], Format::Binary)?,
    )
    .expect("source");
    for (index, body) in [
        "printf '%s\\n%s\\0' \"$$\" \"$1\" > \"$2\"\nwhile :; do :; done\n",
        "printf '%s\\n%s\\0' \"$$\" \"$1\" > \"$2\"\nexec 3< \"$1\"\nwhile :; do :; done\n",
    ]
    .into_iter()
    .enumerate()
    {
        let ready = dir.path().join(format!("ready-{index}"));
        let mut reader = event_reader(&ready);
        let command = script(
            dir.path(),
            body,
            &["{}".to_owned(), ready.display().to_string()],
        );
        let request = execution(&command, Format::Binary, &source, dir.path());
        let generation = s.generation();
        let started = Instant::now();
        let (pid, path) = std::thread::scope(|scope| {
            let worker =
                scope.spawn(|| run_timed(&request, &s, id, generation, Duration::from_millis(500)));
            let pair = pid_and_path(&event(&mut reader));
            assert_eq!(
                worker.join().expect("FIFO worker").unwrap_err().code,
                ErrorCode::SecretFileFailed
            );
            pair
        });
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_reaped(pid);
        assert_removed(&path);
    }
    Ok(())
}

#[test]
fn locking_during_blocked_delivery_releases_account_lock_and_reaps_before_cleanup()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source.bin");
    std::fs::write(&source, seal(&s, id, b"private", Format::Binary)?).expect("source");
    let ready = dir.path().join("ready");
    let mut reader = event_reader(&ready);
    let command = script(
        dir.path(),
        "printf '%s\\n%s\\0' \"$$\" \"$1\" > \"$2\"\nwhile :; do :; done\n",
        &["{}".to_owned(), ready.display().to_string()],
    );
    let request = execution(&command, Format::Binary, &source, dir.path());
    let generation = s.generation();
    let (pid, path) = std::thread::scope(|scope| -> CommandResult<_> {
        let worker =
            scope.spawn(|| run_timed(&request, &s, id, generation, Duration::from_secs(5)));
        let pair = pid_and_path(&event(&mut reader));
        s.with_vault(|v| {
            assert_eq!(v.id(), id);
            Ok(())
        })?;
        assert!(s.lock());
        vault::unlock(&s, &SecretString::from(PASSWORD), None)?;
        assert_eq!(
            worker.join().expect("FIFO worker").unwrap_err().code,
            ErrorCode::Locked
        );
        Ok(pair)
    })?;
    assert_reaped(pid);
    assert_removed(&path);
    Ok(())
}
