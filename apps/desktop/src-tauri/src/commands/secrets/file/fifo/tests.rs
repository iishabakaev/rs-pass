use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rs_pass_devsecrets::{Format, Recipients};
use rs_pass_model::VaultId;
use secrecy::SecretString;

use super::super::super::ring::VaultRing;
use super::super::editing::Editor;
use super::super::execution::Execution;
use super::{run, run_timed};
use crate::commands::tests::{PASSWORD, login, personal, session};
use crate::commands::{items, vault, vaults};
use crate::error::{CommandResult, ErrorCode, internal};
use crate::state::Session;

fn seal(s: &Session, vault: VaultId, plain: &[u8], format: Format) -> CommandResult<Vec<u8>> {
    s.with_vault_id(vault, |v| {
        rs_pass_devsecrets::encrypt(
            plain,
            format,
            &Recipients {
                vault: true,
                users: Vec::new(),
            },
            &VaultRing::new(v),
        )
        .map_err(|e| internal(&e))
    })
}

fn script(directory: &Path, body: &str, args: &[String]) -> Editor {
    let source = directory.join("command.sh");
    std::fs::write(&source, body).expect("command script");
    let args = std::iter::once(source.display().to_string())
        .chain(args.iter().cloned())
        .collect::<Vec<_>>();
    Editor::parse("/bin/sh", &args).expect("literal command")
}

fn execution<'a>(
    command: &'a Editor,
    format: Format,
    source: &'a Path,
    directory: &'a Path,
) -> Execution<'a> {
    Execution {
        command,
        format,
        source,
        directory,
        resolve: false,
        cross_vault: false,
    }
}

fn fifo(path: &Path) {
    nix::unistd::mkfifo(
        path,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .expect("test FIFO");
}

fn event_reader(path: &Path) -> File {
    fifo(path);
    File::from(
        rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .expect("nonblocking event reader"),
    )
}

fn event(reader: &mut File) -> String {
    let started = Instant::now();
    let mut bytes = Vec::new();
    loop {
        let mut chunk = [0; 4096];
        match reader.read(&mut chunk) {
            Ok(n) => bytes.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("event read failed: {e}"),
        }
        if bytes.last() == Some(&0) {
            bytes.pop();
            return String::from_utf8(bytes).expect("UTF-8 event");
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "child ready event deadline"
        );
        let timeout = rustix::event::Timespec {
            tv_sec: 0,
            tv_nsec: 20_000_000,
        };
        rustix::event::poll(
            &mut [rustix::event::PollFd::new(
                &*reader,
                rustix::event::PollFlags::IN,
            )],
            Some(&timeout),
        )
        .expect("event poll");
    }
}

fn pid_and_path(text: &str) -> (rustix::process::Pid, PathBuf) {
    let (pid, path) = text.split_once('\n').expect("PID and path");
    (
        rustix::process::Pid::from_raw(pid.parse().expect("PID")).expect("positive PID"),
        PathBuf::from(path),
    )
}

fn assert_removed(path: &Path) {
    assert!(!path.exists());
    assert!(!path.parent().expect("private directory").exists());
}

fn assert_reaped(pid: rustix::process::Pid) {
    assert_eq!(
        rustix::process::test_kill_process(pid),
        Err(rustix::io::Errno::SRCH)
    );
}

fn assert_private_fifo(path: &Path) {
    let metadata = std::fs::metadata(path).expect("FIFO metadata");
    assert!(metadata.file_type().is_fifo());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        std::fs::metadata(path.parent().expect("private dir"))
            .expect("dir metadata")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}

#[test]
fn user_key_binary_stream_has_private_fifo_literal_arguments_and_no_named_path_after_first_byte()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let directory = dir.path().join("каталог é");
    std::fs::create_dir(&directory).expect("cwd");
    let plain = b"private\0raw\xff\n$HOME {{OTHER}}";
    let encrypted = s.with_vault_id(id, |v| {
        rs_pass_devsecrets::encrypt(
            plain,
            Format::Binary,
            &Recipients {
                vault: false,
                users: vec![v.user_public_key()?],
            },
            &VaultRing::new(v),
        )
        .map_err(|e| internal(&e))
    })?;
    let source = dir.path().join("source.bin");
    std::fs::write(&source, &encrypted).expect("source");
    let ready = dir.path().join("ready");
    let permit = dir.path().join("permit");
    let mut reader = event_reader(&ready);
    fifo(&permit);
    let literal = "space ; $(touch forbidden) * ' \" {other}";
    let command = script(
        dir.path(),
        "set -eu\n[ \"$#\" -eq 6 ]\n[ \"${RS_PASS_SERVICE_TOKEN+x}\" != x ]\nif IFS= read -r ignored; then exit 9; fi\nprintf '%s\\n%s\\0' \"$$\" \"$1\" > \"$5\"\nIFS= read -r go < \"$6\"\nprintf '%s\\0' \"$1\" \"$2\" \"$3\" \"$4\" \"$PWD\" > arguments\nexec 3< \"$1\"\ndd bs=1 count=1 <&3 > seen 2>/dev/null\n[ ! -e \"$1\" ]\ncat <&3 >> seen\n",
        &[
            "{}".to_owned(),
            "--config={}".to_owned(),
            literal.to_owned(),
            "{}::{}".to_owned(),
            ready.display().to_string(),
            permit.display().to_string(),
        ],
    );
    let request = execution(&command, Format::Binary, &source, &directory);
    let generation = s.generation();
    let (pid, path) = std::thread::scope(|scope| -> CommandResult<_> {
        let worker =
            scope.spawn(|| run_timed(&request, &s, id, generation, Duration::from_secs(5)));
        let pair = pid_and_path(&event(&mut reader));
        assert_private_fifo(&pair.1);
        File::options()
            .write(true)
            .open(&permit)
            .expect("permit writer")
            .write_all(b"go\n")
            .expect("permit");
        worker.join().expect("FIFO worker")?;
        Ok(pair)
    })?;
    let arguments = std::fs::read(directory.join("arguments")).expect("arguments");
    let fields = arguments.split(|b| *b == 0).collect::<Vec<_>>();
    assert_eq!(fields[1], format!("--config={}", path.display()).as_bytes());
    assert_eq!(fields[2], literal.as_bytes());
    assert_eq!(fields[3], format!("{0}::{0}", path.display()).as_bytes());
    assert_eq!(
        fields[4],
        directory
            .canonicalize()
            .expect("cwd")
            .as_os_str()
            .as_encoded_bytes()
    );
    assert_eq!(
        std::fs::read(directory.join("seen")).expect("delivered"),
        plain
    );
    assert_eq!(std::fs::read(&source).expect("unchanged source"), encrypted);
    assert!(!directory.join("forbidden").exists());
    assert_reaped(pid);
    assert_removed(&path);
    Ok(())
}

#[test]
fn all_formats_including_empty_binary_stream_the_complete_document() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source");
    let command = script(
        dir.path(),
        "set -eu\nprintf '%s' \"$1\" > path\ncat \"$1\" > seen\n",
        &["{}".to_owned()],
    );
    for (format, plain) in [
        (Format::Binary, b"".as_slice()),
        (
            Format::Json,
            br#"{"VALUE":"private","nested":{"VALUE":"private-nested"}}"#.as_slice(),
        ),
        (
            Format::Yaml,
            b"VALUE: private\nnested:\n  VALUE: private-nested\n".as_slice(),
        ),
        (
            Format::Toml,
            b"VALUE = \"private\"\n[nested]\nVALUE = \"private-nested\"\n".as_slice(),
        ),
        (Format::Env, b"VALUE=private\n".as_slice()),
        (
            Format::Ini,
            b"VALUE=private\n[nested]\nVALUE=private-nested\n".as_slice(),
        ),
    ] {
        let encrypted = seal(&s, id, plain, format)?;
        let expected = s.with_vault_id(id, |v| {
            rs_pass_devsecrets::decrypt(&encrypted, format, &VaultRing::new(v), false)
                .map_err(|e| internal(&e))
        })?;
        std::fs::write(&source, &encrypted).expect("source");
        run(
            &execution(&command, format, &source, dir.path()),
            &s,
            id,
            s.generation(),
        )?;
        assert_eq!(
            std::fs::read(dir.path().join("seen")).expect("document"),
            *expected
        );
        assert_removed(&PathBuf::from(
            std::fs::read_to_string(dir.path().join("path")).expect("path"),
        ));
    }
    Ok(())
}

#[test]
fn integrity_recipient_and_stale_generation_fail_before_source_or_child_access() -> CommandResult<()>
{
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let other = vaults::add(&s, "Other")?.id.parse().expect("vault id");
    let source = dir.path().join("source.json");
    let command = script(dir.path(), "printf launched > seen\n", &["{}".to_owned()]);
    let plain = br#"{"VALUE":"private","nested":{"VALUE":"private-nested"}}"#;
    let mut tampered: serde_json::Value =
        serde_json::from_slice(&seal(&s, id, plain, Format::Json)?).expect("JSON");
    tampered["nested"]["VALUE"] =
        serde_json::Value::String("rs-pass://-/missing/password".to_owned());
    for encrypted in [
        seal(&s, other, plain, Format::Json)?,
        serde_json::to_vec(&tampered).expect("tampered"),
    ] {
        std::fs::write(&source, encrypted).expect("source");
        assert_eq!(
            run(
                &execution(&command, Format::Json, &source, dir.path()),
                &s,
                id,
                s.generation()
            )
            .unwrap_err()
            .code,
            ErrorCode::SecretFileFailed
        );
        assert!(!dir.path().join("seen").exists());
    }
    std::fs::remove_file(&source).expect("remove source");
    let generation = s.generation();
    assert!(s.lock());
    vault::unlock(&s, &SecretString::from(PASSWORD), None)?;
    assert_eq!(
        run(
            &execution(&command, Format::Json, &source, dir.path()),
            &s,
            id,
            generation
        )
        .unwrap_err()
        .code,
        ErrorCode::Locked
    );
    assert!(!dir.path().join("seen").exists());
    Ok(())
}

#[test]
fn fifo_reference_permissions_stay_explicit_and_expansion_stays_one_level() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let item = items::create(&s, &login(Some("private-selected")))?;
    let other: VaultId = vaults::add(&s, "Team")?.id.parse().expect("vault id");
    let remote = items::create_in(&s, &login(Some("private-other")), Some(&other.to_string()))?;
    let literal = "rs-pass://-/missing/password";
    s.with_vault_id(other, |v| {
        let mut value = v.get(remote.parse().expect("item id"))?;
        value.notes = Some(rs_pass_model::SecretText::from(literal.to_owned()));
        Ok(v.put(value)?)
    })?;
    let plain = serde_json::json!({"LOCAL":format!("rs-pass://-/{item}/password"), "OTHER":format!("rs-pass://{other}/{remote}/password"), "ONCE":format!("rs-pass://{other}/{remote}/notes")});
    let source = dir.path().join("source.json");
    std::fs::write(
        &source,
        seal(
            &s,
            id,
            &serde_json::to_vec(&plain).expect("JSON"),
            Format::Json,
        )?,
    )
    .expect("source");
    let seen = dir.path().join("seen");
    let command = script(dir.path(), "cat \"$1\" > seen\n", &["{}".to_owned()]);
    let mut request = execution(&command, Format::Json, &source, dir.path());
    run(&request, &s, id, s.generation())?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&std::fs::read(&seen).expect("literal"))
            .expect("JSON"),
        plain
    );
    std::fs::remove_file(&seen).expect("remove seen");
    request.resolve = true;
    assert_eq!(
        run(&request, &s, id, s.generation()).unwrap_err().code,
        ErrorCode::SecretFileFailed
    );
    assert!(!seen.exists());
    request.cross_vault = true;
    run(&request, &s, id, s.generation())?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&std::fs::read(&seen).expect("resolved"))
            .expect("JSON"),
        serde_json::json!({"LOCAL":"private-selected", "OTHER":"private-other", "ONCE":literal})
    );
    Ok(())
}

#[test]
fn oversized_serialized_plaintext_is_refused_before_fifo_or_spawn() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let item = items::create(&s, &login(Some("private")))?;
    s.with_vault_id(id, |v| {
        let mut value = v.get(item.parse().expect("item id"))?;
        value.notes = Some(rs_pass_model::SecretText::from(
            "v".repeat(usize::try_from(super::super::MAX_BYTES).expect("size")),
        ));
        Ok(v.put(value)?)
    })?;
    let source = dir.path().join("source.json");
    std::fs::write(
        &source,
        seal(
            &s,
            id,
            &serde_json::to_vec(&serde_json::json!({"VALUE":format!("rs-pass://-/{item}/notes")}))
                .expect("JSON"),
            Format::Json,
        )?,
    )
    .expect("source");
    let command = script(dir.path(), "printf launched > seen\n", &["{}".to_owned()]);
    let mut request = execution(&command, Format::Json, &source, dir.path());
    request.resolve = true;
    assert_eq!(
        run(&request, &s, id, s.generation()).unwrap_err().code,
        ErrorCode::UnsupportedFile
    );
    assert!(!dir.path().join("seen").exists());
    Ok(())
}

#[test]
fn replaced_regular_file_never_receives_plaintext() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source.bin");
    std::fs::write(
        &source,
        seal(&s, id, b"private-never-written", Format::Binary)?,
    )
    .expect("source");
    let command = script(
        dir.path(),
        "set -eu\nprintf '%s' \"$1\" > path\nprintf 'replacement' > \"${1}.replacement\"\nln \"${1}.replacement\" retained\nmv \"${1}.replacement\" \"$1\"\nwhile :; do :; done\n",
        &["{}".to_owned()],
    );
    let error = run_timed(
        &execution(&command, Format::Binary, &source, dir.path()),
        &s,
        id,
        s.generation(),
        Duration::from_secs(5),
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::UnsupportedFile);
    let path = PathBuf::from(std::fs::read_to_string(dir.path().join("path")).expect("path"));
    assert_removed(&path);
    assert_eq!(
        std::fs::read(dir.path().join("retained")).expect("retained replacement inode"),
        b"replacement"
    );
    assert!(!dir.path().join("seen").exists());
    Ok(())
}

mod lifecycle;
