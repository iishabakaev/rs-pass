use super::recipients::{
    assert_private_output, metadata, open, plant_user_with_invalid_wrap, seal,
};
use super::*;

fn request(format: Option<SecretFileFormat>, users: &[UserPublicKey]) -> Transform {
    Transform::parse(&SecretFileOptions {
        format,
        action: SecretFileAction::Rotate,
        recipients: users
            .iter()
            .map(UserPublicKey::to_text)
            .collect::<Vec<_>>()
            .join("\n"),
        resolve: false,
        cross_vault: false,
        editor: None,
        command: None,
    })
    .expect("explicit rotation roster")
}

#[test]
fn rotation_retains_only_confirmed_users_with_same_identity_and_current_vault_epoch()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let recipient_dir = tempfile::tempdir().expect("recipient tempdir");
    let s = session(&dir);
    let recipient = session(&recipient_dir);
    for owner in [&s, &recipient] {
        vault::create(owner, &SecretString::from(PASSWORD))?;
    }
    let selected = vaults::add(&s, "Deployment")?.id.parse().expect("vault id");
    let user = recipient.with_vault(|v| Ok(v.user_public_key()?))?;
    let service = rs_pass_crypto::UserKeyset::generate()
        .expect("keyset")
        .public_key()
        .expect("key");
    let users = vec![user.clone(), service.clone()];
    let original = seal(
        &s,
        selected,
        &Recipients {
            vault: true,
            users: users.clone(),
        },
        Format::Json,
        br#"{"secret":"private-rotation","ref":"rs-pass://-/absent/password"}"#,
    )?;
    let member = recipient.with_vault(|v| Ok(v.member_key()))?;
    let epoch = s.with_vault_id(selected, |v| {
        v.share(member, rs_pass_vault::Role::Viewer)?;
        Ok(v.key_epoch())
    })?;
    let source = dir.path().join("app.rs-pass.json");
    let destination = dir.path().join("rotated.json");
    std::fs::write(&source, &original).expect("source");
    // Input order does not have to match the source roster order.
    transform(
        &s,
        selected,
        s.generation(),
        &request(None, &[service, user]),
        &source,
        &destination,
    )?;
    let result = std::fs::read(&destination).expect("output");
    let roster = rs_pass_devsecrets::recipients(&result, Format::Json).expect("roster");
    assert_eq!(
        roster.first(),
        Some(&RecipientInfo::Vault {
            vault: selected,
            epoch
        })
    );
    assert_eq!(roster.len(), 3);
    for (owner, id) in [(&s, selected), (&recipient, personal(&recipient))] {
        assert_eq!(
            open(owner, id, &result, Format::Json)?,
            open(owner, id, &original, Format::Json)?
        );
    }
    let before: serde_json::Value = serde_json::from_slice(&original).expect("json");
    let after: serde_json::Value = serde_json::from_slice(&result).expect("json");
    assert_ne!(before["secret"], after["secret"]);
    assert_eq!(before["ref"], after["ref"]);
    assert_eq!(metadata(&original).get(5..21), metadata(&result).get(5..21));
    assert_eq!(std::fs::read(&source).expect("source"), original);
    assert_private_output(&destination);
    Ok(())
}

#[test]
fn confirmed_rotation_refuses_tampering_overwrite_and_stale_unlock_without_output()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let selected = personal(&s);
    let user = s.with_vault(|v| Ok(v.user_public_key()?))?;
    let original = seal(
        &s,
        selected,
        &Recipients {
            vault: true,
            users: vec![user.clone()],
        },
        Format::Json,
        br#"{"secret":"private-rotation","ref":"rs-pass://-/missing/password"}"#,
    )?;
    let source = dir.path().join("source.json");
    let destination = dir.path().join("rotated.json");
    std::fs::write(&source, &original).expect("source");
    let operation = request(None, &[user]);
    let generation = s.generation();
    let run =
        |destination: &Path| transform(&s, selected, generation, &operation, &source, destination);
    assert_eq!(run(&source).unwrap_err().code, ErrorCode::FileExists);
    let mut tampered: serde_json::Value = serde_json::from_slice(&original).expect("json");
    tampered["ref"] = serde_json::json!("rs-pass://-/different/password");
    std::fs::write(&source, serde_json::to_vec(&tampered).expect("json")).expect("tamper");
    assert_eq!(
        run(&destination).unwrap_err().code,
        ErrorCode::SecretFileFailed
    );
    assert!(!destination.exists());
    std::fs::write(&source, &original).expect("restore");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&source, &destination).expect("symlink");
        assert_eq!(run(&destination).unwrap_err().code, ErrorCode::FileExists);
        assert!(destination.is_symlink());
        std::fs::remove_file(&destination).expect("remove symlink");
    }
    s.lock();
    assert_eq!(run(&destination).unwrap_err().code, ErrorCode::Locked);
    vault::unlock(&s, &SecretString::from(PASSWORD), None)?;
    assert_eq!(run(&destination).unwrap_err().code, ErrorCode::Locked);
    assert!(!destination.exists());
    assert_eq!(std::fs::read(&source).expect("source"), original);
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
fn rotation_requires_valid_unique_bounded_keys_and_refuses_unrelated_permissions() {
    let key = rs_pass_crypto::UserKeyset::generate()
        .expect("keyset")
        .public_key()
        .expect("key")
        .to_text();
    let uppercase = format!(
        "rspk1-{}",
        key.trim_start_matches("rspk1-").to_ascii_uppercase()
    );
    for (recipients, resolve, cross_vault) in [
        ("private-invalid-key".to_owned(), false, false),
        (format!("{key}\n{uppercase}"), false, false),
        ("x".repeat(4097), false, false),
        (" ".repeat(64 * 1024 + 1), false, false),
        (key.clone(), true, false),
        (key.clone(), false, true),
        (key, true, true),
    ] {
        let options = SecretFileOptions {
            format: None,
            action: SecretFileAction::Rotate,
            recipients,
            resolve,
            cross_vault,
            editor: None,
            command: None,
        };
        assert_eq!(
            Transform::parse(&options)
                .err()
                .expect("invalid options")
                .code,
            ErrorCode::InvalidInput
        );
    }
}

#[test]
fn appended_duplicate_missing_or_foreign_recipients_never_authorize_rotation_output()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let selected = personal(&s);
    let other = vaults::add(&s, "Other")?.id.parse().expect("vault id");
    let user = s.with_vault(|v| Ok(v.user_public_key()?))?;
    let attacker = rs_pass_crypto::UserKeyset::generate()
        .expect("keyset")
        .public_key()
        .expect("key");
    let original = seal(
        &s,
        selected,
        &Recipients {
            vault: true,
            users: vec![user.clone()],
        },
        Format::Json,
        br#"{"secret":"private-rotation"}"#,
    )?;
    let source = dir.path().join("source.json");
    let destination = dir.path().join("rotated.json");
    for (bytes, keys, vault) in [
        (
            plant_user_with_invalid_wrap(&original, &attacker),
            vec![user.clone()],
            selected,
        ),
        (
            plant_user_with_invalid_wrap(&original, &user),
            vec![user.clone()],
            selected,
        ),
        (original.clone(), Vec::new(), selected),
        (original.clone(), vec![user.clone(), attacker], selected),
        (original.clone(), vec![user.clone()], other),
        (
            seal(
                &s,
                selected,
                &Recipients {
                    vault: false,
                    users: vec![user.clone()],
                },
                Format::Json,
                br#"{"secret":"private-rotation"}"#,
            )?,
            vec![user],
            selected,
        ),
    ] {
        std::fs::write(&source, &bytes).expect("source");
        let error = transform(
            &s,
            vault,
            s.generation(),
            &request(None, &keys),
            &source,
            &destination,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::SecretFileFailed);
        assert!(
            !serde_json::to_string(&error)
                .expect("error")
                .contains("private-rotation")
        );
        assert!(!destination.exists());
        assert_eq!(std::fs::read(&source).expect("source"), bytes);
    }
    Ok(())
}

#[test]
fn confirmed_rotation_preserves_all_formats_without_resolving_references() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let selected = personal(&s);
    let user = s.with_vault(|v| Ok(v.user_public_key()?))?;
    let source = dir.path().join("source");
    let destination = dir.path().join("rotated");
    for (format, dto, plain) in [
        (
            Format::Json,
            SecretFileFormat::Json,
            br#"{"secret":"private","ref":"rs-pass://-/missing/password"}"#.as_slice(),
        ),
        (
            Format::Yaml,
            SecretFileFormat::Yaml,
            b"secret: private\nref: rs-pass://-/missing/password\n".as_slice(),
        ),
        (
            Format::Toml,
            SecretFileFormat::Toml,
            b"secret = 'private'\nref = 'rs-pass://-/missing/password'\n".as_slice(),
        ),
        (
            Format::Env,
            SecretFileFormat::Env,
            b"SECRET=private\nREF=rs-pass://-/missing/password\n".as_slice(),
        ),
        (
            Format::Ini,
            SecretFileFormat::Ini,
            b"SECRET=private\nREF=rs-pass://-/missing/password\n".as_slice(),
        ),
        (
            Format::Binary,
            SecretFileFormat::Binary,
            b"\x00\xffprivate".as_slice(),
        ),
    ] {
        let bytes = seal(
            &s,
            selected,
            &Recipients {
                vault: true,
                users: vec![user.clone()],
            },
            format,
            plain,
        )?;
        std::fs::write(&source, &bytes).expect("source");
        let operation = request(Some(dto), std::slice::from_ref(&user));
        transform(
            &s,
            selected,
            s.generation(),
            &operation,
            &source,
            &destination,
        )?;
        let rotated = std::fs::read(&destination).expect("output");
        assert_ne!(rotated, bytes);
        assert_eq!(
            open(&s, selected, &rotated, format)?,
            open(&s, selected, &bytes, format)?
        );
        assert_eq!(
            rs_pass_devsecrets::recipients(&rotated, format).expect("roster"),
            rs_pass_devsecrets::recipients(&bytes, format).expect("roster")
        );
        std::fs::remove_file(&destination).expect("remove output");
    }
    Ok(())
}
