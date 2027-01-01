use std::fs::File;
use std::io::Read as _;

use rs_pass_devsecrets::Recipients;
use secrecy::SecretString;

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

#[test]
fn user_recipient_execution_preserves_raw_scalars_literal_arguments_and_working_directory()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let directory = dir.path().join("рабочий каталог é");
    std::fs::create_dir(&directory).expect("working directory");
    let raw = "private quotes\" slash\\ newline\n雪 $HOME {{OTHER}}";
    let literal = "spaces ; $(touch forbidden) * ' \" end";
    let plain = serde_json::to_vec(&serde_json::json!({
        "RAW": raw, "NUMBER": 443, "FLAG": true, "EMPTY": null,
        "RS_PASS_EXEC_NESTED_TEST": {"PASSWORD": "private-nested"},
    }))
    .expect("JSON fixture");
    let user = s.with_vault(|v| Ok(v.user_public_key()?))?;
    let encrypted = seal(
        &s,
        id,
        &plain,
        Format::Json,
        &Recipients {
            vault: false,
            users: vec![user],
        },
    )?;
    let source = dir.path().join("source.rs-pass.json");
    std::fs::write(&source, &encrypted).expect("source");
    let command = script(
        dir.path(),
        "set -eu\n[ -n \"${PATH-}\" ]\n[ \"${RS_PASS_SERVICE_TOKEN+x}\" != x ]\n[ \"${RS_PASS_EXEC_NESTED_TEST+x}\" != x ]\nif IFS= read -r ignored; then exit 9; fi\nprintf '%s\\0' \"$RAW\" \"$NUMBER\" \"$FLAG\" \"$EMPTY\" \"$1\" \"$2\" \"$PWD\" > seen\nprintf '%s' \"$RAW\"\nprintf '%s' \"$RAW\" >&2\n",
        &[literal.to_owned(), "обычный аргумент".to_owned()],
    );
    execution(&command, Format::Json, &source, &directory).run(&s, id, s.generation())?;
    let physical_directory = directory
        .canonicalize()
        .expect("physical working directory");
    let expected = [
        raw,
        "443",
        "true",
        "",
        literal,
        "обычный аргумент",
        physical_directory.to_str().expect("UTF-8"),
    ]
    .into_iter()
    .flat_map(|value| value.as_bytes().iter().copied().chain([0]))
    .collect::<Vec<_>>();
    assert_eq!(
        std::fs::read(directory.join("seen")).expect("child snapshot"),
        expected
    );
    assert!(!directory.join("forbidden").exists());
    assert_eq!(std::fs::read(&source).expect("unchanged source"), encrypted);
    assert_eq!(std::fs::read_dir(&directory).expect("directory").count(), 1);
    Ok(())
}

#[test]
fn all_structured_formats_pass_only_top_level_values_without_a_plaintext_file() -> CommandResult<()>
{
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source.encrypted");
    let command = script(dir.path(), "set -eu\nprintf '%s' \"$VALUE\" > seen\n", &[]);
    for (format, plain) in [
        (
            Format::Json,
            b"{\"VALUE\":\"private-format\",\"nested\":{\"omitted\":\"yes\"}}".as_slice(),
        ),
        (
            Format::Yaml,
            b"VALUE: private-format\nnested:\n  omitted: yes\n".as_slice(),
        ),
        (
            Format::Toml,
            b"VALUE = \"private-format\"\n[nested]\nomitted = \"yes\"\n".as_slice(),
        ),
        (Format::Env, b"VALUE=private-format\n".as_slice()),
        (
            Format::Ini,
            b"VALUE=private-format\n[nested]\nomitted=yes\n".as_slice(),
        ),
    ] {
        let encrypted = seal(&s, id, plain, format, &vault_recipient())?;
        std::fs::write(&source, &encrypted).expect("source");
        execution(&command, format, &source, dir.path()).run(&s, id, s.generation())?;
        assert_eq!(
            std::fs::read(dir.path().join("seen")).expect("child result"),
            b"private-format"
        );
        assert_eq!(std::fs::read(&source).expect("unchanged source"), encrypted);
    }
    Ok(())
}

#[test]
fn execution_references_require_opt_in_and_separate_cross_vault_permission() -> CommandResult<()> {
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
    let plain = serde_json::to_vec(&serde_json::json!({
        "LOCAL": local_ref, "OTHER": other_ref, "ONCE": note_ref,
        "nested": {"unread": literal},
    }))
    .expect("JSON fixture");
    let encrypted = seal(&s, selected, &plain, Format::Json, &vault_recipient())?;
    let source = dir.path().join("source.json");
    let seen = dir.path().join("seen");
    std::fs::write(&source, &encrypted).expect("source");
    let command = script(
        dir.path(),
        "printf '%s\\0' \"$LOCAL\" \"$OTHER\" \"$ONCE\" > seen\n",
        &[],
    );
    let mut request = execution(&command, Format::Json, &source, dir.path());
    request.run(&s, selected, s.generation())?;
    assert_eq!(
        std::fs::read(&seen).expect("literal references"),
        format!("{local_ref}\0{other_ref}\0{note_ref}\0").as_bytes()
    );
    std::fs::remove_file(&seen).expect("remove result");
    request.resolve = true;
    let error = request.run(&s, selected, s.generation()).unwrap_err();
    assert_eq!(error.code, ErrorCode::SecretFileFailed);
    assert_safe(&error, dir.path());
    assert!(!seen.exists());
    request.cross_vault = true;
    request.run(&s, selected, s.generation())?;
    assert_eq!(
        std::fs::read(&seen).expect("resolved result"),
        format!("private-selected\0private-other\0{literal}\0").as_bytes()
    );
    assert_eq!(std::fs::read(&source).expect("unchanged source"), encrypted);
    Ok(())
}

#[test]
fn integrity_wrong_recipient_and_changed_unlock_refuse_execution_before_child_start()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let other = vaults::add(&s, "Other")?.id.parse().expect("vault id");
    let source = dir.path().join("source.json");
    let seen = dir.path().join("seen");
    let command = script(dir.path(), "printf launched > seen\n", &[]);
    let plain = br#"{"VALUE":"private-inline","nested":{"VALUE":"private-nested"}}"#;
    let encrypted = seal(&s, id, plain, Format::Json, &vault_recipient())?;
    let mut tampered: serde_json::Value = serde_json::from_slice(&encrypted).expect("JSON");
    tampered["nested"]["VALUE"] =
        serde_json::Value::String("rs-pass://-/missing/password".to_owned());
    for bytes in [
        seal(&s, other, plain, Format::Json, &vault_recipient())?,
        serde_json::to_vec(&tampered).expect("tampered JSON"),
        plain.to_vec(),
    ] {
        std::fs::write(&source, &bytes).expect("source");
        let error = execution(&command, Format::Json, &source, dir.path())
            .run(&s, id, s.generation())
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::SecretFileFailed);
        assert_safe(&error, dir.path());
        assert!(!seen.exists());
        assert_eq!(std::fs::read(&source).expect("source unchanged"), bytes);
    }
    std::fs::write(&source, &encrypted).expect("source");
    let generation = s.generation();
    assert!(s.lock());
    vault::unlock(&s, &SecretString::from(PASSWORD), None)?;
    assert_eq!(
        execution(&command, Format::Json, &source, dir.path())
            .run(&s, id, generation)
            .unwrap_err()
            .code,
        ErrorCode::Locked
    );
    assert!(!seen.exists());
    Ok(())
}

#[test]
fn invalid_environment_names_nul_and_reserved_token_never_start_a_child() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source.json");
    let seen = dir.path().join("seen");
    let command = script(dir.path(), "printf launched > seen\n", &[]);
    for (name, value) in [
        (String::new(), "private"),
        ("1NAME".to_owned(), "private"),
        ("HAS=EQUAL".to_owned(), "private"),
        ("HAS SPACE".to_owned(), "private"),
        ("СЕКРЕТ".to_owned(), "private"),
        ("X".repeat(129), "private"),
        ("RS_PASS_SERVICE_TOKEN".to_owned(), "private"),
        ("rs_pass_service_token".to_owned(), "private"),
        ("VALUE".to_owned(), "private\0truncated"),
    ] {
        let plain = serde_json::to_vec(&serde_json::json!({name: value})).expect("JSON");
        let encrypted = seal(&s, id, &plain, Format::Json, &vault_recipient())?;
        std::fs::write(&source, &encrypted).expect("source");
        let error = execution(&command, Format::Json, &source, dir.path())
            .run(&s, id, s.generation())
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_safe(&error, dir.path());
        assert!(!seen.exists());
        assert_eq!(std::fs::read(&source).expect("source unchanged"), encrypted);
    }
    Ok(())
}

#[test]
fn environment_count_duplicate_and_combined_name_value_budgets_are_enforced() {
    let value = |name: &str, text: String| (name.to_owned(), Zeroizing::new(text));
    assert_eq!(
        validate_environment(&[
            value("NAME", "one".to_owned()),
            value("NAME", "two".to_owned())
        ])
        .unwrap_err()
        .code,
        ErrorCode::InvalidInput
    );
    let mut many = (0..4096)
        .map(|i| value(&format!("NAME_{i}"), String::new()))
        .collect::<Vec<_>>();
    assert!(validate_environment(&many).is_ok());
    many.push(value("EXTRA", String::new()));
    assert_eq!(
        validate_environment(&many).unwrap_err().code,
        ErrorCode::UnsupportedFile
    );
    let limit = usize::try_from(super::super::MAX_BYTES).expect("size limit");
    let mut exact = vec![value("X", "v".repeat(limit - 1))];
    assert!(validate_environment(&exact).is_ok());
    exact.first_mut().expect("value").1.push('v');
    assert_eq!(
        validate_environment(&exact).unwrap_err().code,
        ErrorCode::UnsupportedFile
    );
}

#[test]
fn ambiguous_working_directory_text_is_refused_before_source_access_or_launch() -> CommandResult<()>
{
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt as _;
    use std::path::PathBuf;

    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let source = dir.path().join("missing-private-source");
    let command = script(dir.path(), "printf launched > seen\n", &[]);
    for directory in [
        PathBuf::from("relative"),
        dir.path().join("work\u{202E}hidden"),
        dir.path().join("work\nline"),
        PathBuf::from(OsString::from_vec(b"/tmp/non-utf8-\xff".to_vec())),
        dir.path().join("x".repeat(4097)),
    ] {
        let error = execution(&command, Format::Json, &source, &directory)
            .run(&s, personal(&s), s.generation())
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert_safe(&error, dir.path());
    }
    assert!(!dir.path().join("seen").exists());
    Ok(())
}

#[test]
fn binary_fifo_directory_and_oversized_sources_never_start_a_child() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source");
    let seen = dir.path().join("seen");
    let command = script(dir.path(), "printf launched > seen\n", &[]);
    let encrypted = seal(
        &s,
        id,
        b"private binary",
        Format::Binary,
        &vault_recipient(),
    )?;
    std::fs::write(&source, encrypted).expect("source");
    assert_eq!(
        execution(&command, Format::Binary, &source, dir.path())
            .run(&s, id, s.generation())
            .unwrap_err()
            .code,
        ErrorCode::InvalidInput
    );
    File::options()
        .write(true)
        .open(&source)
        .expect("source")
        .set_len(super::super::MAX_BYTES + 1)
        .expect("oversized source");
    assert_eq!(
        execution(&command, Format::Json, &source, dir.path())
            .run(&s, id, s.generation())
            .unwrap_err()
            .code,
        ErrorCode::UnsupportedFile
    );
    std::fs::remove_file(&source).expect("remove source");
    std::fs::create_dir(&source).expect("source directory");
    assert_eq!(
        execution(&command, Format::Json, &source, dir.path())
            .run(&s, id, s.generation())
            .unwrap_err()
            .code,
        ErrorCode::UnsupportedFile
    );
    std::fs::remove_dir(&source).expect("remove directory");
    fifo(&source);
    assert_eq!(
        execution(&command, Format::Json, &source, dir.path())
            .run(&s, id, s.generation())
            .unwrap_err()
            .code,
        ErrorCode::UnsupportedFile
    );
    assert!(!seen.exists());
    assert!(s.lock());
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
fn locking_while_command_waits_releases_account_lock_and_reaps_direct_child() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source.json");
    std::fs::write(
        &source,
        seal(
            &s,
            id,
            br#"{"VALUE":"private"}"#,
            Format::Json,
            &vault_recipient(),
        )?,
    )
    .expect("source");
    let ready = dir.path().join("ready");
    let block = dir.path().join("block");
    fifo(&ready);
    fifo(&block);
    let command = script(
        dir.path(),
        "printf '%s' \"$$\" > \"$1\"\nIFS= read -r blocked < \"$2\"\n",
        &[ready.display().to_string(), block.display().to_string()],
    );
    let request = execution(&command, Format::Json, &source, dir.path());
    let generation = s.generation();
    let pid = std::thread::scope(|scope| -> CommandResult<rustix::process::Pid> {
        let worker = scope.spawn(|| request.run_timed(&s, id, generation, Duration::from_secs(5)));
        let mut text = String::new();
        File::open(&ready)
            .expect("ready FIFO")
            .read_to_string(&mut text)
            .expect("ready event");
        let pid = rustix::process::Pid::from_raw(text.parse().expect("direct PID"))
            .expect("positive PID");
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
        Ok(pid)
    })?;
    assert_eq!(
        rustix::process::test_kill_process(pid),
        Err(rustix::io::Errno::SRCH)
    );
    Ok(())
}

#[test]
fn timeout_nonzero_signal_and_missing_program_report_safe_failure() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source.json");
    let encrypted = seal(
        &s,
        id,
        br#"{"VALUE":"private"}"#,
        Format::Json,
        &vault_recipient(),
    )?;
    std::fs::write(&source, &encrypted).expect("source");
    for body in ["exit 7\n", "kill -TERM \"$$\"\n"] {
        let command = script(dir.path(), body, &[]);
        let error = execution(&command, Format::Json, &source, dir.path())
            .run(&s, id, s.generation())
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::SecretFileFailed);
        assert_safe(&error, dir.path());
    }
    let command = script(dir.path(), "while :; do :; done\n", &[]);
    let error = execution(&command, Format::Json, &source, dir.path())
        .run_timed(&s, id, s.generation(), Duration::ZERO)
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::SecretFileFailed);
    assert_safe(&error, dir.path());
    let command = Editor::parse(
        &dir.path()
            .join("missing-private-program")
            .display()
            .to_string(),
        &[],
    )?;
    let error = execution(&command, Format::Json, &source, dir.path())
        .run(&s, id, s.generation())
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Internal);
    assert_safe(&error, dir.path());
    assert_eq!(std::fs::read(&source).expect("unchanged source"), encrypted);
    Ok(())
}
