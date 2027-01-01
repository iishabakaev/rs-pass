use rs_pass_devsecrets::RecipientInfo;
use secrecy::SecretString;

use super::*;
use crate::commands::tests::{PASSWORD, personal, session};
use crate::commands::{vault, vaults};

mod ansible;
mod cross_vault;
#[cfg(unix)]
mod editing_recipients;
mod editor_options;
mod execution_options;
mod recipients;
mod references;
mod rotation;
mod tempfile_options;

fn operation(format: Option<SecretFileFormat>, action: SecretFileAction) -> Transform {
    Transform::parse(&SecretFileOptions {
        format,
        action,
        recipients: String::new(),
        resolve: false,
        cross_vault: false,
        editor: None,
        command: None,
    })
    .expect("vault-only operation")
}

#[test]
fn selected_vault_protects_config_without_resolving_references_or_changing_source()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let selected = vaults::add(&s, "Deployment")?.id.parse().expect("vault id");
    let source = dir.path().join("app.json");
    let encrypted = dir
        .path()
        .join(suggested_name(&source, SecretFileAction::Encrypt));
    let decrypted = dir.path().join("decrypted.json");
    let plain = br#"{"PASSWORD":"never-log-this","REF":"rs-pass://-/absent/password"}"#;
    std::fs::write(&source, plain).expect("source");
    let run = |vault, action, source: &Path, destination: &Path| {
        transform(
            &s,
            vault,
            s.generation(),
            &operation(None, action),
            source,
            destination,
        )
    };

    run(selected, SecretFileAction::Encrypt, &source, &encrypted)?;
    assert_eq!(std::fs::read(&source).expect("source"), plain);
    let sealed = std::fs::read_to_string(&encrypted).expect("encrypted");
    assert!(!sealed.contains("never-log-this"));
    assert!(sealed.contains("rs-pass://-/absent/password"));
    let wrong = run(
        personal(&s),
        SecretFileAction::Decrypt,
        &encrypted,
        &decrypted,
    )
    .unwrap_err();
    assert_eq!(wrong.code, ErrorCode::SecretFileFailed);
    assert!(!decrypted.exists());

    run(selected, SecretFileAction::Decrypt, &encrypted, &decrypted)?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&std::fs::read(&decrypted).expect("decrypted"))
            .expect("json"),
        serde_json::from_slice::<serde_json::Value>(plain).expect("json"),
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&decrypted)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    Ok(())
}

#[test]
fn binary_override_accepts_user_recipient_and_refuses_tampered_output() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let source = dir.path().join("old.rs-pass.ini");
    let destination = dir.path().join("opened.ini");
    let plain = b"\x00\xffbinary payload";
    let mut encrypted = s.with_vault(|v| {
        let ring = VaultRing::new(v);
        let user = v.user_public_key()?;
        rs_pass_devsecrets::encrypt(
            plain,
            Format::Binary,
            &Recipients {
                vault: false,
                users: vec![user],
            },
            &ring,
        )
        .map_err(|e| internal(&e))
    })?;
    std::fs::write(&source, &encrypted).expect("source");
    let run = |format| {
        transform(
            &s,
            id,
            s.generation(),
            &operation(format, SecretFileAction::Decrypt),
            &source,
            &destination,
        )
    };
    assert_eq!(run(None).unwrap_err().code, ErrorCode::SecretFileFailed);
    run(Some(SecretFileFormat::Binary))?;
    assert_eq!(std::fs::read(&destination).expect("output"), plain);
    std::fs::remove_file(&destination).expect("remove");
    let data = encrypted
        .windows(5)
        .position(|bytes| bytes == b"data:")
        .expect("data");
    let ciphertext = encrypted.get_mut(data + 25).expect("ciphertext byte");
    *ciphertext = if *ciphertext == b'A' { b'B' } else { b'A' };
    std::fs::write(&source, &encrypted).expect("tampered source");
    assert_eq!(
        run(Some(SecretFileFormat::Binary)).unwrap_err().code,
        ErrorCode::SecretFileFailed
    );
    assert!(!destination.exists());
    Ok(())
}

#[test]
fn no_destination_survives_lock_oversize_or_publication_failure() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let generation = s.generation();
    let source = dir.path().join("source.bin");
    let destination = dir.path().join("protected.bin");
    std::fs::write(&source, b"private payload").expect("source");
    std::fs::write(&destination, b"keep existing").expect("existing");
    let run = || {
        transform(
            &s,
            id,
            generation,
            &operation(None, SecretFileAction::Encrypt),
            &source,
            &destination,
        )
    };
    assert_eq!(run().unwrap_err().code, ErrorCode::FileExists);
    assert_eq!(
        std::fs::read(&destination).expect("output"),
        b"keep existing"
    );
    std::fs::remove_file(&destination).expect("remove");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&source, &destination).expect("symlink");
        assert_eq!(run().unwrap_err().code, ErrorCode::FileExists);
        assert_eq!(std::fs::read(&source).expect("source"), b"private payload");
        std::fs::remove_file(&destination).expect("remove link");
    }
    File::options()
        .write(true)
        .open(&source)
        .expect("source")
        .set_len(MAX_BYTES + 1)
        .expect("size");
    assert_eq!(run().unwrap_err().code, ErrorCode::UnsupportedFile);
    assert!(!destination.exists());
    s.lock();
    assert_eq!(run().unwrap_err().code, ErrorCode::Locked);
    vault::unlock(&s, &SecretString::from(PASSWORD), None)?;
    assert_eq!(run().unwrap_err().code, ErrorCode::Locked);
    assert!(!destination.exists());
    assert_eq!(
        std::fs::read_dir(dir.path())
            .expect("directory")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp"))
            .count(),
        0
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn picked_fifo_is_refused_without_waiting_for_a_writer_or_blocking_lock() -> CommandResult<()> {
    use nix::sys::stat::Mode;
    use nix::unistd::mkfifo;

    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let source = dir.path().join("pipe");
    let destination = dir.path().join("protected");
    mkfifo(&source, Mode::S_IRUSR | Mode::S_IWUSR).expect("FIFO");
    // No writer opens the FIFO: a blocking read-open here would prevent locking the vault.
    let error = transform(
        &s,
        personal(&s),
        s.generation(),
        &operation(None, SecretFileAction::Encrypt),
        &source,
        &destination,
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::UnsupportedFile);
    assert!(!destination.exists());
    assert!(s.lock());
    Ok(())
}

#[test]
fn rotation_keeps_references_and_moves_the_only_vault_recipient_to_current_epoch()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let other_dir = tempfile::tempdir().expect("other tempdir");
    let s = session(&dir);
    let other = session(&other_dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    vault::create(&other, &SecretString::from(PASSWORD))?;
    let selected = vaults::add(&s, "Deployment")?.id.parse().expect("vault id");
    let member = other.with_vault(|v| Ok(v.member_key()))?;
    let plain = br#"{"PASSWORD":"never-log-this","PORT":443,"REF":"rs-pass://-/absent/password"}"#;
    let encrypted = s.with_vault_id(selected, |v| {
        rs_pass_devsecrets::encrypt(
            plain,
            Format::Json,
            &Recipients {
                vault: true,
                users: Vec::new(),
            },
            &VaultRing::new(v),
        )
        .map_err(|e| internal(&e))
    })?;
    let epoch = s.with_vault_id(selected, |v| {
        v.share(member, rs_pass_vault::Role::Viewer)?;
        Ok(v.key_epoch())
    })?;
    let source = dir.path().join("app.rs-pass.json");
    let destination = dir
        .path()
        .join(suggested_name(&source, SecretFileAction::Rotate));
    std::fs::write(&source, &encrypted).expect("source");
    transform(
        &s,
        selected,
        s.generation(),
        &operation(None, SecretFileAction::Rotate),
        &source,
        &destination,
    )?;
    let rotated = std::fs::read(&destination).expect("rotated");
    assert_eq!(std::fs::read(&source).expect("source"), encrypted);
    let before: serde_json::Value = serde_json::from_slice(&encrypted).expect("json");
    let after: serde_json::Value = serde_json::from_slice(&rotated).expect("json");
    for key in ["PASSWORD", "PORT"] {
        assert_ne!(before.get(key), after.get(key));
    }
    assert_eq!(before.get("REF"), after.get("REF"));
    let recipients = rs_pass_devsecrets::recipients(&rotated, Format::Json).expect("recipients");
    assert_eq!(
        recipients,
        [rs_pass_devsecrets::RecipientInfo::Vault {
            vault: selected,
            epoch
        }]
    );
    let opened = s.with_vault_id(selected, |v| {
        rs_pass_devsecrets::decrypt(&rotated, Format::Json, &VaultRing::new(v), false)
            .map_err(|e| internal(&e))
    })?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&opened).expect("json"),
        serde_json::from_slice::<serde_json::Value>(plain).expect("json")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&destination)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    Ok(())
}

#[test]
fn binary_rotation_requires_vault_only_recipients_and_tampering_writes_nothing() -> CommandResult<()>
{
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let plain = b"\x00\xffprivate binary";
    let encrypted = s.with_vault(|v| {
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
    let source = dir.path().join("old.rs-pass.ini");
    let destination = dir.path().join("rotated.rs-pass.ini");
    std::fs::write(&source, &encrypted).expect("source");
    let run = || {
        transform(
            &s,
            id,
            s.generation(),
            &operation(Some(SecretFileFormat::Binary), SecretFileAction::Rotate),
            &source,
            &destination,
        )
    };
    assert_eq!(run().unwrap_err().code, ErrorCode::SecretFileFailed);
    assert!(!destination.exists());
    assert_eq!(std::fs::read(&source).expect("source"), encrypted);
    let encrypted = s.with_vault(|v| {
        rs_pass_devsecrets::encrypt(
            plain,
            Format::Binary,
            &Recipients {
                vault: true,
                users: Vec::new(),
            },
            &VaultRing::new(v),
        )
        .map_err(|e| internal(&e))
    })?;
    std::fs::write(&source, &encrypted).expect("vault-only source");
    run()?;
    let rotated = std::fs::read(&destination).expect("rotated");
    assert_ne!(rotated, encrypted);
    assert_eq!(
        rs_pass_devsecrets::recipients(&rotated, Format::Binary).expect("recipients"),
        rs_pass_devsecrets::recipients(&encrypted, Format::Binary).expect("recipients")
    );
    let opened = s.with_vault(|v| {
        rs_pass_devsecrets::decrypt(&rotated, Format::Binary, &VaultRing::new(v), false)
            .map_err(|e| internal(&e))
    })?;
    assert_eq!(opened.as_slice(), plain);
    std::fs::remove_file(&destination).expect("remove");
    let mut tampered = encrypted;
    let data = tampered
        .windows(5)
        .position(|bytes| bytes == b"data:")
        .expect("data");
    let ciphertext = tampered.get_mut(data + 25).expect("ciphertext byte");
    *ciphertext = if *ciphertext == b'A' { b'B' } else { b'A' };
    std::fs::write(&source, &tampered).expect("tampered source");
    assert_eq!(run().unwrap_err().code, ErrorCode::SecretFileFailed);
    assert!(!destination.exists());
    assert_eq!(std::fs::read(&source).expect("source"), tampered);
    Ok(())
}

#[test]
fn rotation_refuses_user_recipients_vault_replacement_same_path_and_stale_unlock()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let selected = vaults::add(&s, "Deployment")?.id.parse().expect("vault id");
    let mut encrypted = s.with_vault_id(selected, |v| {
        rs_pass_devsecrets::encrypt(
            b"SECRET=private",
            Format::Env,
            &Recipients {
                vault: true,
                users: vec![v.user_public_key()?],
            },
            &VaultRing::new(v),
        )
        .map_err(|e| internal(&e))
    })?;
    // This account can decrypt through its user key even with a different vault selected.
    s.with_vault(|v| {
        rs_pass_devsecrets::decrypt(&encrypted, Format::Env, &VaultRing::new(v), false)
            .map_err(|e| internal(&e))
    })?;
    let source = dir.path().join("app.rs-pass.env");
    let destination = dir.path().join("rotated.rs-pass.env");
    std::fs::write(&source, &encrypted).expect("source");
    let generation = s.generation();
    let run = |vault, destination: &Path| {
        transform(
            &s,
            vault,
            generation,
            &operation(None, SecretFileAction::Rotate),
            &source,
            destination,
        )
    };
    assert_eq!(
        run(personal(&s), &destination).unwrap_err().code,
        ErrorCode::SecretFileFailed
    );
    assert!(!destination.exists());
    assert_eq!(
        run(selected, &destination).unwrap_err().code,
        ErrorCode::SecretFileFailed
    );
    assert!(!destination.exists());
    assert_eq!(std::fs::read(&source).expect("source"), encrypted);
    encrypted = s.with_vault_id(selected, |v| {
        rs_pass_devsecrets::encrypt(
            b"SECRET=private",
            Format::Env,
            &Recipients {
                vault: true,
                users: Vec::new(),
            },
            &VaultRing::new(v),
        )
        .map_err(|e| internal(&e))
    })?;
    std::fs::write(&source, &encrypted).expect("vault-only source");

    assert_eq!(
        run(selected, &source).unwrap_err().code,
        ErrorCode::FileExists
    );
    assert_eq!(std::fs::read(&source).expect("source"), encrypted);
    s.lock();
    assert_eq!(
        run(selected, &destination).unwrap_err().code,
        ErrorCode::Locked
    );
    vault::unlock(&s, &SecretString::from(PASSWORD), None)?;
    assert_eq!(
        run(selected, &destination).unwrap_err().code,
        ErrorCode::Locked
    );
    assert!(!destination.exists());
    assert_eq!(std::fs::read(&source).expect("source"), encrypted);
    assert_eq!(
        std::fs::read_dir(dir.path())
            .expect("directory")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp"))
            .count(),
        0
    );
    Ok(())
}

#[test]
fn pasted_public_key_grants_file_access_without_granting_vault_or_reference_access()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let other_dir = tempfile::tempdir().expect("recipient tempdir");
    let stranger_dir = tempfile::tempdir().expect("stranger tempdir");
    let s = session(&dir);
    let other = session(&other_dir);
    let stranger = session(&stranger_dir);
    for owner in [&s, &other, &stranger] {
        vault::create(owner, &SecretString::from(PASSWORD))?;
    }
    let selected = vaults::add(&s, "Deployment")?.id.parse().expect("vault id");
    let key = other.with_vault(|v| Ok(v.user_public_key()?.to_text()))?;
    let request = Transform::parse(&SecretFileOptions {
        format: None,
        action: SecretFileAction::Encrypt,
        recipients: format!("\n {key} \r\n\n"),
        resolve: false,
        cross_vault: false,
        editor: None,
        command: None,
    })?;
    let source = dir.path().join("app.json");
    let encrypted = dir.path().join("app.rs-pass.json");
    let plain = br#"{"PASSWORD":"never-log-this","REF":"rs-pass://-/absent/password"}"#;
    std::fs::write(&source, plain).expect("source");
    transform(&s, selected, s.generation(), &request, &source, &encrypted)?;
    assert_eq!(std::fs::read(&source).expect("source"), plain);
    let bytes = std::fs::read(&encrypted).expect("encrypted");
    let text = std::str::from_utf8(&bytes).expect("json");
    assert!(!text.contains("never-log-this"));
    assert!(text.contains("rs-pass://-/absent/password"));
    assert!(matches!(
        rs_pass_devsecrets::recipients(&bytes, Format::Json).expect("recipients").as_slice(),
        [RecipientInfo::Vault { vault, .. }, RecipientInfo::User { .. }] if *vault == selected
    ));
    let open = |owner: &Session, vault, output: &Path| {
        transform(
            owner,
            vault,
            owner.generation(),
            &operation(None, SecretFileAction::Decrypt),
            &encrypted,
            output,
        )
    };
    for (owner, id, name) in [
        (&s, selected, "vault.json"),
        (&other, personal(&other), "user.json"),
    ] {
        let output = dir.path().join(name);
        open(owner, id, &output)?;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(output).expect("output"))
                .expect("json"),
            serde_json::from_slice::<serde_json::Value>(plain).expect("json"),
        );
    }
    let denied = dir.path().join("denied.json");
    for owner in [&s, &stranger] {
        assert_eq!(
            open(owner, personal(owner), &denied).unwrap_err().code,
            ErrorCode::SecretFileFailed
        );
        assert!(!denied.exists());
    }
    let rotated = dir.path().join("rotated.json");
    assert_eq!(
        transform(
            &s,
            selected,
            s.generation(),
            &operation(None, SecretFileAction::Rotate),
            &encrypted,
            &rotated,
        )
        .unwrap_err()
        .code,
        ErrorCode::SecretFileFailed,
    );
    assert!(!rotated.exists());
    assert_eq!(std::fs::read(encrypted).expect("encrypted"), bytes);
    Ok(())
}

#[test]
fn malformed_duplicate_excessive_or_non_encryption_recipients_are_refused_statically() {
    let keys: Vec<_> = (0..17)
        .map(|_| {
            rs_pass_crypto::UserKeyset::generate()
                .expect("keyset")
                .public_key()
                .expect("public key")
                .to_text()
        })
        .collect();
    let key = keys.first().expect("key");
    let sixteen = keys.iter().take(16).cloned().collect::<Vec<_>>().join("\n");
    let accepted = Transform::parse(&SecretFileOptions {
        format: None,
        action: SecretFileAction::Encrypt,
        recipients: sixteen,
        resolve: false,
        cross_vault: false,
        editor: None,
        command: None,
    })
    .expect("sixteen recipients");
    assert_eq!(accepted.users.len(), 16);
    let uppercase = format!(
        "rspk1-{}",
        key.trim_start_matches("rspk1-").to_ascii_uppercase()
    );
    for (action, recipients) in [
        (
            SecretFileAction::Encrypt,
            "private-invalid-key-marker".to_owned(),
        ),
        (SecretFileAction::Encrypt, format!("{key}\n {uppercase} ")),
        (SecretFileAction::Encrypt, keys.join("\n")),
        (SecretFileAction::Encrypt, "x".repeat(4097)),
        (SecretFileAction::Encrypt, " ".repeat(64 * 1024 + 1)),
        (SecretFileAction::Decrypt, key.clone()),
        (SecretFileAction::ImportAnsible, key.clone()),
    ] {
        let error = Transform::parse(&SecretFileOptions {
            format: None,
            action,
            recipients,
            resolve: false,
            cross_vault: false,
            editor: None,
            command: None,
        })
        .err()
        .expect("invalid recipients");
        assert_eq!(error, ErrorCode::InvalidInput.into());
    }
}
