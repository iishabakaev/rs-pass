use super::recipients::{
    assert_private_output, metadata, open, plant_user_with_invalid_wrap, seal,
};
use super::*;
use crate::commands::secrets::SecretFileEditor;

fn request(format: Option<SecretFileFormat>, users: &[UserPublicKey], dir: &Path) -> Transform {
    let script = dir.join("editor.sh");
    std::fs::write(
        &script,
        "set -eu\nprintf started > \"$1\"\ncp \"$2\" \"$3\"\n",
    )
    .expect("editor script");
    Transform::parse(&SecretFileOptions {
        format,
        action: SecretFileAction::Edit,
        recipients: users
            .iter()
            .map(UserPublicKey::to_text)
            .collect::<Vec<_>>()
            .join("\n"),
        resolve: false,
        cross_vault: false,
        editor: Some(SecretFileEditor {
            program: "/bin/sh".to_owned(),
            args: [script, dir.join("launched"), dir.join("desired")]
                .map(|p| p.display().to_string())
                .to_vec(),
        }),
        command: None,
    })
    .expect("explicit editor roster")
}

#[test]
fn confirmed_edit_retains_users_but_never_uses_source_wraps_as_output_authority()
-> CommandResult<()> {
    let directories: Vec<_> = (0..3)
        .map(|_| tempfile::tempdir().expect("tempdir"))
        .collect();
    let sessions: Vec<_> = directories.iter().map(session).collect();
    for owner in &sessions {
        vault::create(owner, &SecretString::from(PASSWORD))?;
    }
    let [s, user, service] = sessions.as_slice() else {
        unreachable!("three sessions");
    };
    let dir = directories[0].path();
    let selected = vaults::add(s, "Deployment")?.id.parse().expect("vault id");
    let user_key = user.with_vault(|v| Ok(v.user_public_key()?))?;
    let service_key = service.with_vault(|v| Ok(v.user_public_key()?))?;
    let original = seal(
        s,
        selected,
        &Recipients {
            vault: true,
            users: vec![user_key.clone(), service_key.clone()],
        },
        Format::Json,
        br#"{"CHANGE":"before","KEEP":"private","REF":"rs-pass://-/absent/password"}"#,
    )?;
    let member = user.with_vault(|v| Ok(v.member_key()))?;
    let epoch = s.with_vault_id(selected, |v| {
        v.share(member, rs_pass_vault::Role::Viewer)?;
        Ok(v.key_epoch())
    })?;
    let source = dir.join("source.json");
    let destination = dir.join("edited.json");
    let desired = br#"{"CHANGE":"after","KEEP":"private","REF":"rs-pass://-/absent/password"}"#;
    std::fs::write(&source, &original).expect("source");
    std::fs::write(dir.join("desired"), desired).expect("editor fixture");
    let operation = request(None, &[service_key, user_key], dir);
    transform(
        s,
        selected,
        s.generation(),
        &operation,
        &source,
        &destination,
    )?;
    let output = std::fs::read(&destination).expect("output");
    let roster = rs_pass_devsecrets::recipients(&output, Format::Json).expect("roster");
    assert_eq!(
        roster.first(),
        Some(&RecipientInfo::Vault {
            vault: selected,
            epoch
        })
    );
    assert_eq!(roster.len(), 3);
    for (owner, id) in [
        (s, selected),
        (user, personal(user)),
        (service, personal(service)),
    ] {
        let plain = open(owner, id, &output, Format::Json)?;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&plain).expect("json"),
            serde_json::from_slice::<serde_json::Value>(desired).expect("desired")
        );
    }
    let before: serde_json::Value = serde_json::from_slice(&original).expect("json");
    let after: serde_json::Value = serde_json::from_slice(&output).expect("json");
    assert_ne!(before["CHANGE"], after["CHANGE"]);
    assert_eq!(before["KEEP"], after["KEEP"]);
    assert_eq!(before["REF"], after["REF"]);
    assert_eq!(metadata(&original).get(5..21), metadata(&output).get(5..21));
    assert_eq!(std::fs::read(&source).expect("source"), original);
    assert_private_output(&destination);
    assert_eq!(
        std::fs::read_dir(dir)
            .expect("directory")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp"))
            .count(),
        0
    );
    Ok(())
}

#[test]
fn confirmed_roster_cannot_authorize_a_forged_v2_before_editor_launch() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let selected = personal(&s);
    let user = rs_pass_crypto::UserKeyset::generate()?.public_key()?;
    let service = rs_pass_crypto::UserKeyset::generate()?.public_key()?;
    let plain = br#"{"secret":"private-edit","ref":"rs-pass://-/missing/password"}"#;
    let initial = seal(
        &s,
        selected,
        &Recipients {
            vault: true,
            users: vec![user.clone()],
        },
        Format::Json,
        plain,
    )?;
    let planted = plant_user_with_invalid_wrap(&initial, &service);
    let operation = request(None, &[user.clone(), service.clone()], dir.path());
    let source = dir.path().join("source.json");
    let destination = dir.path().join("edited.json");
    std::fs::write(&source, &planted).expect("source");
    std::fs::write(dir.path().join("desired"), plain).expect("editor fixture");
    let run = || {
        transform(
            &s,
            selected,
            s.generation(),
            &operation,
            &source,
            &destination,
        )
    };
    let failure = run().unwrap_err();
    assert_eq!(failure.code, ErrorCode::SecretFileFailed);
    let error = serde_json::to_string(&failure).expect("error");
    assert!(!error.contains("private-edit"));
    assert!(!error.contains("rs-pass://"));
    assert!(!dir.path().join("launched").exists());
    assert!(!destination.exists());
    assert_eq!(std::fs::read(&source).expect("unchanged source"), planted);

    let original = seal(
        &s,
        selected,
        &Recipients {
            vault: true,
            users: vec![user, service],
        },
        Format::Json,
        plain,
    )?;
    std::fs::write(&source, &original).expect("restore authenticated source");
    run()?;
    assert!(dir.path().join("launched").exists());
    assert_eq!(std::fs::read(&source).expect("source"), original);
    let opened = open(
        &s,
        selected,
        &std::fs::read(&destination).expect("output"),
        Format::Json,
    )?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&opened).expect("JSON"),
        serde_json::from_slice::<serde_json::Value>(plain).expect("JSON")
    );
    Ok(())
}

#[test]
fn roster_mismatch_or_integrity_failure_refuses_edit_before_launch_and_publication()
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
    let plain = br#"{"secret":"private-edit","ref":"rs-pass://-/missing/password"}"#;
    let original = seal(
        &s,
        selected,
        &Recipients {
            vault: true,
            users: vec![user.clone()],
        },
        Format::Json,
        plain,
    )?;
    let mut tampered: serde_json::Value = serde_json::from_slice(&original).expect("json");
    tampered["ref"] = serde_json::json!("rs-pass://-/different/password");
    let source = dir.path().join("source.json");
    let destination = dir.path().join("edited.json");
    std::fs::write(dir.path().join("desired"), plain).expect("editor fixture");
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
        (original.clone(), vec![], selected),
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
                plain,
            )?,
            vec![user.clone()],
            selected,
        ),
        (
            serde_json::to_vec(&tampered).expect("json"),
            vec![user],
            selected,
        ),
    ] {
        std::fs::write(&source, &bytes).expect("source");
        let error = transform(
            &s,
            vault,
            s.generation(),
            &request(None, &keys, dir.path()),
            &source,
            &destination,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::SecretFileFailed);
        assert!(
            !serde_json::to_string(&error)
                .expect("error")
                .contains("private-edit")
        );
        assert!(!dir.path().join("launched").exists());
        assert!(!destination.exists());
        assert_eq!(std::fs::read(&source).expect("source"), bytes);
    }
    let operation = request(None, &[], dir.path());
    let stale = s.generation();
    s.lock();
    vault::unlock(&s, &SecretString::from(PASSWORD), None)?;
    assert_eq!(
        transform(&s, selected, stale, &operation, &source, &destination)
            .unwrap_err()
            .code,
        ErrorCode::Locked
    );
    assert!(!dir.path().join("launched").exists());
    assert!(!destination.exists());
    Ok(())
}

#[test]
fn confirmed_edit_preserves_all_formats_and_literal_references() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let selected = personal(&s);
    let user = s.with_vault(|v| Ok(v.user_public_key()?))?;
    let source = dir.path().join("source");
    let destination = dir.path().join("edited");
    for (format, dto, before, after) in [
        (
            Format::Json,
            SecretFileFormat::Json,
            br#"{"secret":"before","ref":"rs-pass://-/missing/password"}"#.as_slice(),
            br#"{"secret":"after","ref":"rs-pass://-/missing/password"}"#.as_slice(),
        ),
        (
            Format::Yaml,
            SecretFileFormat::Yaml,
            b"secret: before\nref: rs-pass://-/missing/password\n".as_slice(),
            b"secret: after\nref: rs-pass://-/missing/password\n".as_slice(),
        ),
        (
            Format::Toml,
            SecretFileFormat::Toml,
            b"secret = 'before'\nref = 'rs-pass://-/missing/password'\n".as_slice(),
            b"secret = 'after'\nref = 'rs-pass://-/missing/password'\n".as_slice(),
        ),
        (
            Format::Env,
            SecretFileFormat::Env,
            b"SECRET=before\nREF=rs-pass://-/missing/password\n".as_slice(),
            b"SECRET=after\nREF=rs-pass://-/missing/password\n".as_slice(),
        ),
        (
            Format::Ini,
            SecretFileFormat::Ini,
            b"SECRET=before\nREF=rs-pass://-/missing/password\n".as_slice(),
            b"SECRET=after\nREF=rs-pass://-/missing/password\n".as_slice(),
        ),
        (
            Format::Binary,
            SecretFileFormat::Binary,
            b"\x00\xffbefore".as_slice(),
            b"\x00\xffafter".as_slice(),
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
            before,
        )?;
        std::fs::write(&source, &bytes).expect("source");
        std::fs::write(dir.path().join("desired"), after).expect("editor fixture");
        transform(
            &s,
            selected,
            s.generation(),
            &request(Some(dto), std::slice::from_ref(&user), dir.path()),
            &source,
            &destination,
        )?;
        let edited = std::fs::read(&destination).expect("output");
        let expected = seal(
            &s,
            selected,
            &Recipients {
                vault: true,
                users: vec![],
            },
            format,
            after,
        )?;
        assert_eq!(
            open(&s, selected, &edited, format)?,
            open(&s, selected, &expected, format)?
        );
        assert_eq!(
            rs_pass_devsecrets::recipients(&edited, format).expect("roster"),
            rs_pass_devsecrets::recipients(&bytes, format).expect("roster")
        );
        assert_eq!(std::fs::read(&source).expect("source"), bytes);
        std::fs::remove_file(&destination).expect("remove output");
    }
    Ok(())
}
