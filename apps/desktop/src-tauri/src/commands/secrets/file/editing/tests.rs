use std::os::unix::fs::PermissionsExt as _;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rs_pass_devsecrets::Recipients;
use secrecy::SecretString;

use super::*;
use crate::commands::tests::{PASSWORD, personal, session};
use crate::commands::{vault, vaults};

fn run(
    session: &Session,
    vault: VaultId,
    generation: u64,
    editor: &Editor,
    format: Format,
    source: &Path,
    destination: &Path,
) -> CommandResult<()> {
    Edit {
        editor,
        format,
        users: &[],
        source,
        destination,
    }
    .run(session, vault, generation)
}

fn run_timed(
    session: &Session,
    vault: VaultId,
    generation: u64,
    editor: &Editor,
    format: Format,
    paths: (&Path, &Path),
    timeout: Duration,
) -> CommandResult<()> {
    Edit {
        editor,
        format,
        users: &[],
        source: paths.0,
        destination: paths.1,
    }
    .run_timed(session, vault, generation, timeout)
}

fn encrypted(
    s: &Session,
    id: VaultId,
    plain: &[u8],
    recipients: &Recipients,
) -> CommandResult<Vec<u8>> {
    s.with_vault_id(id, |v| {
        rs_pass_devsecrets::encrypt(plain, Format::Json, recipients, &VaultRing::new(v))
            .map_err(|e| secret_error(&e))
    })
}

fn single_vault() -> Recipients {
    Recipients {
        vault: true,
        users: Vec::new(),
    }
}

fn script(dir: &Path, body: &str, args: &[String]) -> Editor {
    let path = dir.join("editor.sh");
    std::fs::write(&path, body).expect("editor script");
    let args = std::iter::once(path.to_string_lossy().into_owned())
        .chain(args.iter().cloned())
        .collect::<Vec<_>>();
    Editor::parse("/bin/sh", &args).expect("literal editor")
}

fn fifo(path: &Path) {
    nix::unistd::mkfifo(
        path,
        nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
    )
    .expect("FIFO");
}

fn assert_mode(path: &Path, expected: u32) {
    assert_eq!(
        std::fs::metadata(path)
            .expect("private metadata")
            .permissions()
            .mode()
            & 0o777,
        expected
    );
}

fn identity_and_wraps(json: &serde_json::Value) -> Vec<u8> {
    let mut bytes = Base64UrlUnpadded::decode_vec(json["rs_pass"].as_str().expect("metadata"))
        .expect("base64 metadata");
    // v1 CBOR's final field is key 3 and the 105-byte digest seal (version, nonce, commitment, digest and tag). Everything before it
    // includes the file identity and the exact recipient wraps, which editing must retain.
    let split = bytes.len().checked_sub(108).expect("v1 metadata");
    assert_eq!(
        bytes.get(split..split + 3),
        Some([3, 0x58, 0x69].as_slice())
    );
    bytes.truncate(split);
    bytes
}

fn assert_edited_output(
    s: &Session,
    original: &[u8],
    destination: &Path,
    desired: &[u8],
) -> CommandResult<()> {
    let output = std::fs::read(destination).expect("encrypted output");
    let before: serde_json::Value = serde_json::from_slice(original).expect("original json");
    let after: serde_json::Value = serde_json::from_slice(&output).expect("output json");
    assert_eq!(before["KEEP"], after["KEEP"]);
    assert_eq!(before["REF"], after["REF"]);
    assert_ne!(before["CHANGE"], after["CHANGE"]);
    assert_eq!(identity_and_wraps(&before), identity_and_wraps(&after));
    let plain = s.with_vault(|v| {
        rs_pass_devsecrets::decrypt(&output, Format::Json, &VaultRing::new(v), false)
            .map_err(|e| secret_error(&e))
    })?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&plain).expect("decrypted"),
        serde_json::from_slice::<serde_json::Value>(desired).expect("desired")
    );
    assert_mode(destination, 0o600);
    Ok(())
}

#[test]
fn external_edit_waits_without_account_lock_and_keeps_unchanged_ciphertext_and_literal_arguments()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let original = encrypted(
        &s,
        id,
        br#"{"CHANGE":"before","KEEP":"never-change","REF":"rs-pass://-/absent/password"}"#,
        &single_vault(),
    )?;
    let source = dir.path().join("source.json");
    let destination = dir.path().join("edited.json");
    let changed = dir.path().join("new.json");
    let desired =
        br#"{"CHANGE":"after","KEEP":"never-change","REF":"rs-pass://-/absent/password"}"#;
    std::fs::write(&source, &original).expect("source");
    std::fs::write(&changed, desired).expect("edited plaintext fixture");
    let ready = dir.path().join("ready");
    let release = dir.path().join("release");
    let proof = dir.path().join("literal-argument");
    fifo(&ready);
    fifo(&release);
    let literal = "spaces ; $(touch forbidden) * ' \" end";
    let editor = script(
        dir.path(),
        "set -eu\nprintf '%s' \"$6\" > \"$1\"\nIFS= read -r reply < \"$2\"\nprintf '%s' \"$5\" > \"$4\"\ncp \"$3\" \"$6\"\n",
        &[
            ready.display().to_string(),
            release.display().to_string(),
            changed.display().to_string(),
            proof.display().to_string(),
            literal.to_owned(),
        ],
    );
    let generation = s.generation();
    let temporary = std::thread::scope(|scope| -> CommandResult<PathBuf> {
        let worker = scope.spawn(|| {
            run_timed(
                &s,
                id,
                generation,
                &editor,
                Format::Json,
                (&source, &destination),
                Duration::from_secs(5),
            )
        });
        let path = PathBuf::from(std::fs::read_to_string(&ready).expect("editor ready event"));
        assert_mode(&path, 0o600);
        assert_mode(path.parent().expect("private directory"), 0o700);
        let plaintext: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("plaintext")).expect("json");
        assert_eq!(plaintext["CHANGE"], "before");
        // Reading the vault here would deadlock if the editor retained the account lock.
        s.with_vault(|v| {
            assert_eq!(v.id(), id);
            Ok(())
        })?;
        std::fs::write(&release, b"continue\n").expect("release editor");
        worker.join().expect("edit thread")?;
        Ok(path)
    })?;
    assert!(!temporary.parent().expect("temporary directory").exists());
    assert_eq!(
        std::fs::read(&proof).expect("argument proof"),
        literal.as_bytes()
    );
    assert_eq!(std::fs::read(&source).expect("unchanged source"), original);
    assert_edited_output(&s, &original, &destination, desired)?;
    Ok(())
}

#[test]
fn editing_without_explicit_users_refuses_user_foreign_and_tampered_rosters_before_launch()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let other = vaults::add(&s, "Other")?.id.parse().expect("vault id");
    let user = s.with_vault(|v| Ok(v.user_public_key()?))?;
    let source = dir.path().join("source.json");
    let destination = dir.path().join("output.json");
    let launched = dir.path().join("launched");
    let editor = script(
        dir.path(),
        "printf started > \"$1\"\n",
        &[launched.display().to_string()],
    );
    let plain = br#"{"VALUE":"private"}"#;
    let vault_only = encrypted(&s, id, plain, &single_vault())?;
    let mut tampered: serde_json::Value = serde_json::from_slice(&vault_only).expect("json");
    tampered["VALUE"] = serde_json::Value::String("rs-pass://-/absent/password".to_owned());
    let sources = [
        encrypted(
            &s,
            id,
            plain,
            &Recipients {
                vault: true,
                users: vec![user.clone()],
            },
        )?,
        encrypted(
            &s,
            id,
            plain,
            &Recipients {
                vault: false,
                users: vec![user],
            },
        )?,
        encrypted(&s, other, plain, &single_vault())?,
        serde_json::to_vec(&tampered).expect("tampered json"),
    ];
    for bytes in sources {
        std::fs::write(&source, &bytes).expect("source");
        let error = run(
            &s,
            id,
            s.generation(),
            &editor,
            Format::Json,
            &source,
            &destination,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::SecretFileFailed);
        let diagnostic = serde_json::to_string(&error).expect("sanitized error");
        assert!(!diagnostic.contains("private"));
        assert!(!diagnostic.contains(&dir.path().display().to_string()));
        assert!(!launched.exists());
        assert!(!destination.exists());
        assert_eq!(
            std::fs::read(&source).expect("source stays unchanged"),
            bytes
        );
    }
    Ok(())
}

#[test]
fn edited_malformed_symlink_fifo_and_oversized_files_never_publish_and_are_cleaned()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source.json");
    let destination = dir.path().join("output.json");
    let capture = dir.path().join("private-path");
    let protected = dir.path().join("keep.json");
    std::fs::write(&protected, b"keep this file").expect("protected file");
    let original = encrypted(&s, id, br#"{"VALUE":"private"}"#, &single_vault())?;
    std::fs::write(&source, &original).expect("source");
    for (body, expected) in [
        (
            "printf '%s' \"$2\" > \"$1\"; printf 'malformed{' > \"$2\"",
            ErrorCode::SecretFileFailed,
        ),
        (
            "printf '%s' \"$2\" > \"$1\"; exit 7",
            ErrorCode::SecretFileFailed,
        ),
        (
            "printf '%s' \"$3\" > \"$1\"; rm \"$3\"; ln -s \"$2\" \"$3\"",
            ErrorCode::Internal,
        ),
        (
            "printf '%s' \"$2\" > \"$1\"; rm \"$2\"; mkfifo \"$2\"",
            ErrorCode::UnsupportedFile,
        ),
        (
            "printf '%s' \"$2\" > \"$1\"; dd if=/dev/zero of=\"$2\" bs=1048576 count=17",
            ErrorCode::UnsupportedFile,
        ),
    ] {
        let extra = if body.contains("$3") {
            vec![
                capture.display().to_string(),
                protected.display().to_string(),
            ]
        } else {
            vec![capture.display().to_string()]
        };
        let editor = script(dir.path(), body, &extra);
        let error = run(
            &s,
            id,
            s.generation(),
            &editor,
            Format::Json,
            &source,
            &destination,
        )
        .unwrap_err();
        assert_eq!(error.code, expected);
        let temporary = PathBuf::from(std::fs::read_to_string(&capture).expect("temporary path"));
        assert!(!temporary.parent().expect("temporary directory").exists());
        assert!(!destination.exists());
        assert_eq!(
            std::fs::read(&protected).expect("protected"),
            b"keep this file"
        );
        assert_eq!(std::fs::read(&source).expect("source unchanged"), original);
    }
    Ok(())
}

#[test]
fn lock_during_external_edit_stops_the_child_removes_plaintext_and_refuses_new_session()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source.json");
    let destination = dir.path().join("output.json");
    let original = encrypted(&s, id, br#"{"VALUE":"private"}"#, &single_vault())?;
    std::fs::write(&source, &original).expect("source");
    let ready = dir.path().join("ready");
    let block = dir.path().join("block");
    fifo(&ready);
    fifo(&block);
    let editor = script(
        dir.path(),
        "printf '%s' \"$3\" > \"$1\"; IFS= read -r blocked < \"$2\"\n",
        &[ready.display().to_string(), block.display().to_string()],
    );
    let generation = s.generation();
    let temporary = std::thread::scope(|scope| -> CommandResult<PathBuf> {
        let worker = scope.spawn(|| {
            run_timed(
                &s,
                id,
                generation,
                &editor,
                Format::Json,
                (&source, &destination),
                Duration::from_secs(5),
            )
        });
        let mut path = String::new();
        File::open(&ready)
            .expect("ready fifo")
            .read_to_string(&mut path)
            .expect("ready event");
        assert!(s.lock());
        vault::unlock(&s, &SecretString::from(PASSWORD), None)?;
        assert_eq!(
            worker.join().expect("edit thread").unwrap_err().code,
            ErrorCode::Locked
        );
        Ok(PathBuf::from(path))
    })?;
    assert!(!temporary.parent().expect("temporary directory").exists());
    assert!(!destination.exists());
    assert_eq!(std::fs::read(&source).expect("source unchanged"), original);
    assert_eq!(
        run(
            &s,
            id,
            generation,
            &editor,
            Format::Json,
            &source,
            &destination
        )
        .unwrap_err()
        .code,
        ErrorCode::Locked
    );
    Ok(())
}

#[test]
fn timeout_launch_failure_and_existing_destination_never_replace_source_or_leave_plaintext()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("source.json");
    let destination = dir.path().join("output.json");
    let original = encrypted(&s, id, br#"{"VALUE":"private"}"#, &single_vault())?;
    std::fs::write(&source, &original).expect("source");
    let editor = script(dir.path(), "while :; do :; done\n", &[]);
    let error = run_timed(
        &s,
        id,
        s.generation(),
        &editor,
        Format::Json,
        (&source, &destination),
        Duration::ZERO,
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::SecretFileFailed);
    assert!(!destination.exists());
    let missing = Editor::parse(&dir.path().join("absent-editor").display().to_string(), &[])?;
    assert_eq!(
        run(
            &s,
            id,
            s.generation(),
            &missing,
            Format::Json,
            &source,
            &destination
        )
        .unwrap_err()
        .code,
        ErrorCode::Internal
    );
    assert!(!destination.exists());
    let editor = script(dir.path(), "exit 0\n", &[]);
    std::fs::write(&destination, b"keep destination").expect("existing destination");
    assert_eq!(
        run(
            &s,
            id,
            s.generation(),
            &editor,
            Format::Json,
            &source,
            &destination
        )
        .unwrap_err()
        .code,
        ErrorCode::FileExists
    );
    assert_eq!(
        std::fs::read(&destination).expect("destination"),
        b"keep destination"
    );
    std::fs::remove_file(&destination).expect("remove destination");
    std::os::unix::fs::symlink(&source, &destination).expect("destination symlink");
    assert_eq!(
        run(
            &s,
            id,
            s.generation(),
            &editor,
            Format::Json,
            &source,
            &destination
        )
        .unwrap_err()
        .code,
        ErrorCode::FileExists
    );
    assert_eq!(std::fs::read(&source).expect("source unchanged"), original);
    Ok(())
}

#[test]
fn invisible_approval_text_is_refused_without_changing_valid_unicode_editor_arguments() {
    let path = "/редакторы/éditeur";
    assert!(Editor::parse(path, &["обычный аргумент".to_owned()]).is_ok());
    for hidden in [
        '\n',
        '\u{00AD}',
        '\u{061C}',
        '\u{180E}',
        '\u{200B}',
        '\u{2028}',
        '\u{202E}',
        '\u{2060}',
        '\u{2066}',
        '\u{FEFF}',
        '\u{FFF9}',
        '\u{E0001}',
    ] {
        let arg = format!("--wait{hidden}--upload");
        assert_eq!(
            Editor::parse("/trusted/editor", &[arg]).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            Editor::parse(&format!("/trusted/{hidden}editor"), &[])
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
    }
    let editor = Editor::parse(
        path,
        &["with spaces".to_owned(), String::new(), "\\\"".to_owned()],
    )
    .expect("literal arguments");
    assert_eq!(
        editor.description(),
        format!("{path:?}\n\"with spaces\"\n\"\"\n\"\\\\\\\"\"")
    );
}
