use std::fs::File;
use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use rs_pass_devsecrets::{Format, Recipients};
use secrecy::SecretString;

use super::super::super::ring::VaultRing;
use super::super::editing::Editor;
use super::super::execution::Execution;
use super::*;
use crate::commands::tests::{PASSWORD, login, personal, session};
use crate::commands::{items, vault, vaults};

fn seal(
    session: &Session,
    vault: VaultId,
    plain: &[u8],
    format: Format,
    recipients: &Recipients,
) -> CommandResult<Vec<u8>> {
    session.with_vault_id(vault, |v| {
        rs_pass_devsecrets::encrypt(plain, format, recipients, &VaultRing::new(v))
            .map_err(|e| internal(&e))
    })
}

fn vault_recipient() -> Recipients {
    Recipients {
        vault: true,
        users: Vec::new(),
    }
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

fn assert_safe(error: &CommandError, directory: &Path) {
    let serialized = serde_json::to_string(error).expect("safe error");
    for private in [
        "private",
        "rs-pass://",
        "command.sh",
        &directory.display().to_string(),
    ] {
        assert!(!serialized.contains(private));
    }
}

fn assert_removed(path: &Path) {
    assert!(!path.exists());
    assert!(!path.parent().expect("temporary directory").exists());
}

#[test]
fn user_recipient_file_preserves_binary_literal_arguments_and_working_directory()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let directory = dir.path().join("рабочий каталог é");
    std::fs::create_dir(&directory).expect("working directory");
    let plain = b"private\0raw\xff\nquotes\" slash\\ $HOME {{OTHER}}";
    let user = s.with_vault(|v| Ok(v.user_public_key()?))?;
    let encrypted = seal(
        &s,
        id,
        plain,
        Format::Binary,
        &Recipients {
            vault: false,
            users: vec![user],
        },
    )?;
    let source = dir.path().join("source.rs-pass.bin");
    std::fs::write(&source, &encrypted).expect("source");
    let literal = "spaces ; $(touch forbidden) * ' \" {other}";
    let command = script(
        dir.path(),
        "set -eu\n[ \"$#\" -eq 4 ]\n[ -n \"${PATH-}\" ]\n[ \"${RS_PASS_SERVICE_TOKEN+x}\" != x ]\nif IFS= read -r ignored; then exit 9; fi\ncat \"$1\" > seen\nprintf '%s\\0' \"$1\" \"$2\" \"$3\" \"$4\" \"$PWD\" > arguments\ncat \"$1\"\ncat \"$1\" >&2\n",
        &[
            "{}".to_owned(),
            "--config={}".to_owned(),
            literal.to_owned(),
            "{}::{}".to_owned(),
        ],
    );
    run(
        &execution(&command, Format::Binary, &source, &directory),
        &s,
        id,
        s.generation(),
    )?;
    let arguments = std::fs::read(directory.join("arguments")).expect("child arguments");
    let fields = arguments.split(|byte| *byte == 0).collect::<Vec<_>>();
    let temporary = PathBuf::from(std::str::from_utf8(fields[0]).expect("temporary path"));
    assert_eq!(
        fields[1],
        format!("--config={}", temporary.display()).as_bytes()
    );
    assert_eq!(fields[2], literal.as_bytes());
    assert_eq!(
        fields[3],
        format!("{0}::{0}", temporary.display()).as_bytes()
    );
    assert_eq!(
        fields[4],
        directory
            .canonicalize()
            .expect("physical cwd")
            .as_os_str()
            .as_encoded_bytes()
    );
    assert_eq!(
        std::fs::read(directory.join("seen")).expect("child file"),
        plain
    );
    assert_eq!(std::fs::read(&source).expect("unchanged source"), encrypted);
    assert_eq!(
        temporary.file_name().expect("fixed basename"),
        "secrets.bin"
    );
    assert_removed(&temporary);
    assert!(!directory.join("forbidden").exists());
    Ok(())
}

#[test]
fn all_structured_formats_deliver_the_complete_document_with_nested_values() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source.encrypted");
    let command = script(
        dir.path(),
        "set -eu\ncat \"$1\" > seen\nprintf '%s' \"$1\" > path\n",
        &["{}".to_owned()],
    );
    for (format, plain, extension) in [
        (
            Format::Json,
            b"{\"VALUE\":\"private-format\",\"nested\":{\"VALUE\":\"private-nested\"}}".as_slice(),
            "json",
        ),
        (
            Format::Yaml,
            b"VALUE: private-format\nnested:\n  VALUE: private-nested\n".as_slice(),
            "yaml",
        ),
        (
            Format::Toml,
            b"VALUE = \"private-format\"\n[nested]\nVALUE = \"private-nested\"\n".as_slice(),
            "toml",
        ),
        (Format::Env, b"VALUE=private-format\n".as_slice(), "env"),
        (
            Format::Ini,
            b"VALUE=private-format\n[nested]\nVALUE=private-nested\n".as_slice(),
            "ini",
        ),
    ] {
        let encrypted = seal(&s, id, plain, format, &vault_recipient())?;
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
            std::fs::read(dir.path().join("seen")).expect("complete file"),
            *expected
        );
        let path = PathBuf::from(
            std::fs::read_to_string(dir.path().join("path")).expect("temporary path"),
        );
        assert_eq!(path.extension().expect("format extension"), extension);
        assert_removed(&path);
        assert_eq!(std::fs::read(&source).expect("unchanged source"), encrypted);
    }
    Ok(())
}

#[test]
fn file_references_need_opt_in_and_cross_vault_permission_and_expand_once() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let selected = personal(&s);
    let local = items::create(&s, &login(Some("private-selected")))?;
    let other: VaultId = vaults::add(&s, "Team")?.id.parse().expect("vault id");
    let remote = items::create_in(&s, &login(Some("private-other")), Some(&other.to_string()))?;
    let literal = "rs-pass://-/absent/password";
    s.with_vault_id(other, |v| {
        let mut value = v.get(remote.parse().expect("item id"))?;
        value.notes = Some(rs_pass_model::SecretText::from(literal.to_owned()));
        Ok(v.put(value)?)
    })?;
    let local_ref = format!("rs-pass://-/{local}/password");
    let other_ref = format!("rs-pass://{other}/{remote}/password");
    let note_ref = format!("rs-pass://{other}/{remote}/notes");
    let plain =
        serde_json::json!({"LOCAL":local_ref, "nested":{"OTHER":other_ref, "ONCE":note_ref}});
    let encrypted = seal(
        &s,
        selected,
        &serde_json::to_vec(&plain).expect("JSON fixture"),
        Format::Json,
        &vault_recipient(),
    )?;
    let source = dir.path().join("source.json");
    let seen = dir.path().join("seen");
    std::fs::write(&source, &encrypted).expect("source");
    let command = script(dir.path(), "cat \"$1\" > seen\n", &["{}".to_owned()]);
    let mut request = execution(&command, Format::Json, &source, dir.path());
    run(&request, &s, selected, s.generation())?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&std::fs::read(&seen).expect("literal file"))
            .expect("JSON"),
        plain
    );
    std::fs::remove_file(&seen).expect("remove result");
    request.resolve = true;
    let error = run(&request, &s, selected, s.generation()).unwrap_err();
    assert_eq!(error.code, ErrorCode::SecretFileFailed);
    assert_safe(&error, dir.path());
    assert!(!seen.exists());
    request.cross_vault = true;
    run(&request, &s, selected, s.generation())?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&std::fs::read(&seen).expect("resolved file"))
            .expect("JSON"),
        serde_json::json!({"LOCAL":"private-selected", "nested":{"OTHER":"private-other", "ONCE":literal}})
    );
    assert_eq!(std::fs::read(&source).expect("unchanged source"), encrypted);
    Ok(())
}

#[test]
fn wrong_recipient_tampered_nested_values_and_stale_session_never_start_a_child()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let other = vaults::add(&s, "Other")?.id.parse().expect("vault id");
    let source = dir.path().join("source.json");
    let command = script(dir.path(), "printf launched > seen\n", &["{}".to_owned()]);
    let plain = br#"{"VALUE":"private-inline","nested":{"VALUE":"private-nested"}}"#;
    let encrypted = seal(&s, id, plain, Format::Json, &vault_recipient())?;
    let mut tampered: serde_json::Value = serde_json::from_slice(&encrypted).expect("JSON");
    tampered["nested"]["VALUE"] =
        serde_json::Value::String("rs-pass://-/absent/password".to_owned());
    for bytes in [
        seal(&s, other, plain, Format::Json, &vault_recipient())?,
        serde_json::to_vec(&tampered).expect("tampered JSON"),
        plain.to_vec(),
    ] {
        std::fs::write(&source, &bytes).expect("source");
        let error = run(
            &execution(&command, Format::Json, &source, dir.path()),
            &s,
            id,
            s.generation(),
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::SecretFileFailed);
        assert_safe(&error, dir.path());
        assert!(!dir.path().join("seen").exists());
        assert_eq!(std::fs::read(&source).expect("unchanged source"), bytes);
    }
    std::fs::write(&source, encrypted).expect("source");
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

fn fifo(path: &Path) {
    nix::unistd::mkfifo(
        path,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .expect("FIFO");
}

#[test]
fn source_directory_fifo_and_oversized_file_never_start_a_child() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source");
    let command = script(dir.path(), "printf launched > seen\n", &["{}".to_owned()]);
    let check = || {
        let error = run(
            &execution(&command, Format::Binary, &source, dir.path()),
            &s,
            id,
            s.generation(),
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::UnsupportedFile);
        assert_safe(&error, dir.path());
        assert!(!dir.path().join("seen").exists());
    };
    File::create(&source)
        .expect("source")
        .set_len(super::super::MAX_BYTES + 1)
        .expect("oversized source");
    check();
    std::fs::remove_file(&source).expect("remove source");
    std::fs::create_dir(&source).expect("source directory");
    check();
    std::fs::remove_dir(&source).expect("remove directory");
    fifo(&source);
    check();
    assert!(s.lock());
    Ok(())
}

#[test]
fn private_staging_releases_account_lock_and_locking_reaps_child_before_cleanup()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source.bin");
    let encrypted = seal(
        &s,
        id,
        b"private-staged",
        Format::Binary,
        &vault_recipient(),
    )?;
    std::fs::write(&source, &encrypted).expect("source");
    let ready = dir.path().join("ready");
    let block = dir.path().join("block");
    fifo(&ready);
    fifo(&block);
    let command = script(
        dir.path(),
        "printf '%s\\n%s' \"$$\" \"$1\" > \"$2\"\nIFS= read -r blocked < \"$3\"\n",
        &[
            "{}".to_owned(),
            ready.display().to_string(),
            block.display().to_string(),
        ],
    );
    let request = execution(&command, Format::Binary, &source, dir.path());
    let generation = s.generation();
    let (pid, path) = std::thread::scope(|scope| -> CommandResult<_> {
        let worker =
            scope.spawn(|| run_timed(&request, &s, id, generation, Duration::from_secs(5)));
        let mut text = String::new();
        File::open(&ready)
            .expect("ready FIFO")
            .read_to_string(&mut text)
            .expect("ready event");
        let (pid, path) = text.split_once('\n').expect("PID and path");
        let pid =
            rustix::process::Pid::from_raw(pid.parse().expect("direct PID")).expect("positive PID");
        let path = PathBuf::from(path);
        assert!(path.is_file());
        assert_eq!(
            std::fs::metadata(&path)
                .expect("file metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(path.parent().expect("private directory"))
                .expect("directory metadata")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::read(&path).expect("closed complete file"),
            b"private-staged"
        );
        s.with_vault(|v| {
            assert_eq!(v.id(), id);
            Ok(())
        })?;
        assert!(s.lock());
        vault::unlock(&s, &SecretString::from(PASSWORD), None)?;
        assert_eq!(
            worker.join().expect("execution thread").unwrap_err().code,
            ErrorCode::Locked
        );
        Ok((pid, path))
    })?;
    assert_eq!(
        rustix::process::test_kill_process(pid),
        Err(rustix::io::Errno::SRCH)
    );
    assert_removed(&path);
    assert_eq!(std::fs::read(&source).expect("unchanged source"), encrypted);
    Ok(())
}

#[test]
fn nonzero_signal_timeout_and_start_failure_return_safe_errors_and_cleanup() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source.bin");
    let encrypted = seal(&s, id, b"private", Format::Binary, &vault_recipient())?;
    std::fs::write(&source, &encrypted).expect("source");
    for body in [
        "printf '%s' \"$1\" > path\nexit 7\n",
        "printf '%s' \"$1\" > path\nkill -TERM \"$$\"\n",
    ] {
        let command = script(dir.path(), body, &["{}".to_owned()]);
        let error = run(
            &execution(&command, Format::Binary, &source, dir.path()),
            &s,
            id,
            s.generation(),
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::SecretFileFailed);
        assert_safe(&error, dir.path());
        let path = PathBuf::from(
            std::fs::read_to_string(dir.path().join("path")).expect("temporary path"),
        );
        assert_removed(&path);
    }
    let command = script(dir.path(), "while :; do :; done\n", &["{}".to_owned()]);
    let error = run_timed(
        &execution(&command, Format::Binary, &source, dir.path()),
        &s,
        id,
        s.generation(),
        Duration::ZERO,
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::SecretFileFailed);
    assert_safe(&error, dir.path());
    let command = Editor::parse(
        &dir.path()
            .join("missing-private-program")
            .display()
            .to_string(),
        &["{}".to_owned()],
    )?;
    let error = run(
        &execution(&command, Format::Binary, &source, dir.path()),
        &s,
        id,
        s.generation(),
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::Internal);
    assert_safe(&error, dir.path());
    assert_eq!(std::fs::read(&source).expect("unchanged source"), encrypted);
    Ok(())
}

#[test]
fn successful_child_exit_cannot_report_success_when_staging_cleanup_fails() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source.bin");
    let encrypted = seal(&s, id, b"private", Format::Binary, &vault_recipient())?;
    std::fs::write(&source, &encrypted).expect("source");
    let command = script(
        dir.path(),
        "set -eu\nprintf '%s' \"$1\" > path\nprivate_dir=${1%/*}\nrm \"$1\"\nrmdir \"$private_dir\"\nprintf private-leftover > \"$private_dir\"\n",
        &["{}".to_owned()],
    );
    let result = run(
        &execution(&command, Format::Binary, &source, dir.path()),
        &s,
        id,
        s.generation(),
    );
    let path =
        PathBuf::from(std::fs::read_to_string(dir.path().join("path")).expect("temporary path"));
    let replacement = path.parent().expect("replaced directory");
    assert!(replacement.is_file());
    assert_eq!(
        std::fs::read(replacement).expect("replacement"),
        b"private-leftover"
    );
    std::fs::remove_file(replacement).expect("remove test-created leftover");
    let error = result.unwrap_err();
    assert_eq!(error.code, ErrorCode::Internal);
    assert_safe(&error, dir.path());
    assert_eq!(std::fs::read(&source).expect("unchanged source"), encrypted);
    Ok(())
}

#[test]
fn serialized_reference_expansion_above_plaintext_limit_never_starts_a_child() -> CommandResult<()>
{
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let item = items::create(&s, &login(Some("private")))?;
    s.with_vault_id(id, |v| {
        let mut value = v.get(item.parse().expect("item id"))?;
        value.notes = Some(rs_pass_model::SecretText::from("v".repeat(
            usize::try_from(super::super::MAX_BYTES).expect("desktop size limit"),
        )));
        Ok(v.put(value)?)
    })?;
    let plain =
        serde_json::to_vec(&serde_json::json!({"VALUE":format!("rs-pass://-/{item}/notes")}))
            .expect("JSON fixture");
    let encrypted = seal(&s, id, &plain, Format::Json, &vault_recipient())?;
    let source = dir.path().join("source.json");
    std::fs::write(&source, &encrypted).expect("source");
    let command = script(dir.path(), "printf launched > seen\n", &["{}".to_owned()]);
    let mut request = execution(&command, Format::Json, &source, dir.path());
    request.resolve = true;
    let error = run(&request, &s, id, s.generation()).unwrap_err();
    assert_eq!(error.code, ErrorCode::UnsupportedFile);
    assert_safe(&error, dir.path());
    assert!(!dir.path().join("seen").exists());
    assert_eq!(std::fs::read(&source).expect("unchanged source"), encrypted);
    Ok(())
}
