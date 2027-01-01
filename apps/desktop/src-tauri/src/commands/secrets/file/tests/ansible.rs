use super::*;

const FIXTURE_PASSWORD: &str = "fixture-password-1";
const WHOLE_11: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../crates/devsecrets/tests/fixtures/ansible/vault-1.1.yaml"
));
const WHOLE_12: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../crates/devsecrets/tests/fixtures/ansible/vault-1.2.yaml"
));
const INLINE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../crates/devsecrets/tests/fixtures/ansible/inline.yaml"
));
const BINARY: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../crates/devsecrets/tests/fixtures/ansible/non-utf8.vault"
));

fn request(password_file: &Path, format: Option<SecretFileFormat>) -> Transform {
    let mut request = operation(format, SecretFileAction::ImportAnsible);
    request.password_file = Some(password_file.to_path_buf());
    request
}

fn assert_imported(
    s: &Session,
    selected: VaultId,
    destination: &Path,
    format: Format,
) -> CommandResult<Zeroizing<Vec<u8>>> {
    let bytes = std::fs::read(destination).expect("encrypted destination");
    assert!(matches!(
        rs_pass_devsecrets::recipients(&bytes, format).expect("recipients").as_slice(),
        [RecipientInfo::Vault { vault, .. }] if *vault == selected
    ));
    s.with_vault(|v| {
        assert!(matches!(
            rs_pass_devsecrets::decrypt(&bytes, format, &VaultRing::new(v), false),
            Err(rs_pass_devsecrets::Error::NoRecipient)
        ));
        Ok(())
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(destination)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    s.with_vault_id(selected, |v| {
        rs_pass_devsecrets::decrypt(&bytes, format, &VaultRing::new(v), false)
            .map_err(|e| internal(&e))
    })
}

#[test]
fn ansible_import_seals_whole_inline_and_binary_files_only_for_the_selected_vault()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let selected = vaults::add(&s, "Deployment")?.id.parse().expect("vault id");
    let password_file = dir.path().join("ansible-password");
    let source = dir.path().join("deployment.secret");
    let destination = dir.path().join("imported.rs-pass.yaml");
    for (fixture, ending, format) in [
        (WHOLE_11, "", None),
        (WHOLE_12, "\n", None),
        (INLINE, "\r\n", Some(SecretFileFormat::Yaml)),
        (BINARY, "\n", Some(SecretFileFormat::Binary)),
    ] {
        let password = format!("{FIXTURE_PASSWORD}{ending}");
        std::fs::write(&password_file, password.as_bytes()).expect("password file");
        std::fs::write(&source, fixture).expect("source");
        transform(
            &s,
            selected,
            s.generation(),
            &request(&password_file, format),
            &source,
            &destination,
        )?;
        assert_eq!(std::fs::read(&source).expect("source"), fixture);
        assert_eq!(
            std::fs::read(&password_file).expect("password file"),
            password.as_bytes()
        );
        let format = format.map_or(Format::Yaml, from_dto);
        let plain = assert_imported(&s, selected, &destination, format)?;
        if format == Format::Binary {
            assert_eq!(plain.as_slice(), [0xff]);
        } else {
            let plain = std::str::from_utf8(&plain).expect("YAML plaintext");
            if fixture == INLINE {
                for value in [
                    "visible",
                    "123",
                    "first",
                    "second",
                    "{{ lookup('env', 'TOKEN') }}",
                ] {
                    assert!(plain.contains(value));
                }
                assert!(!plain.contains("!vault"));
            } else {
                assert!(plain.contains("db_password: hunter2"));
                assert!(plain.contains("token: abc123"));
            }
            let sealed = std::fs::read_to_string(&destination).expect("encrypted YAML");
            for value in ["hunter2", "abc123", "{{ lookup('env', 'TOKEN') }}"] {
                assert!(!sealed.contains(value));
            }
        }
        std::fs::remove_file(&destination).expect("remove encrypted destination");
    }
    assert!(
        std::fs::read_dir(dir.path())
            .expect("directory")
            .filter_map(Result::ok)
            .all(|entry| !entry.file_name().to_string_lossy().starts_with(".tmp"))
    );
    Ok(())
}

#[test]
fn ansible_import_refuses_wrong_password_tampering_and_invalid_documents_without_output()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let source = dir.path().join("deployment.yaml");
    let password_file = dir.path().join("password");
    let destination = dir.path().join("imported.yaml");
    let mut tampered = WHOLE_11.to_vec();
    let digit = tampered
        .iter_mut()
        .rfind(|byte| byte.is_ascii_hexdigit())
        .expect("hex digit");
    *digit = if *digit == b'0' { b'1' } else { b'0' };
    for (fixture, password, format) in [
        (WHOLE_11, "wrong-password", None),
        (WHOLE_11, " fixture-password-1 ", None),
        (tampered.as_slice(), FIXTURE_PASSWORD, None),
        (b"token: !vault broken\n".as_slice(), FIXTURE_PASSWORD, None),
        (
            b"token: ordinary-plaintext\n".as_slice(),
            FIXTURE_PASSWORD,
            None,
        ),
        (INLINE, FIXTURE_PASSWORD, Some(SecretFileFormat::Json)),
    ] {
        std::fs::write(&source, fixture).expect("source");
        std::fs::write(&password_file, password).expect("password file");
        let error = transform(
            &s,
            personal(&s),
            s.generation(),
            &request(&password_file, format),
            &source,
            &destination,
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::SecretFileFailed);
        assert!(!destination.exists());
        assert_eq!(std::fs::read(&source).expect("source"), fixture);
    }
    Ok(())
}

#[test]
fn ansible_password_file_validation_publication_and_unlock_guards_leave_no_plaintext()
-> CommandResult<()> {
    for (recipients, resolve) in [("rspk1-untrusted", false), ("", true)] {
        let error = Transform::parse(&SecretFileOptions {
            format: None,
            action: SecretFileAction::ImportAnsible,
            recipients: recipients.to_owned(),
            resolve,
            cross_vault: false,
            editor: None,
            command: None,
        })
        .err()
        .expect("invalid import options");
        assert_eq!(error.code, ErrorCode::InvalidInput);
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    let generation = s.generation();
    let source = dir.path().join("deployment.yaml");
    let password_file = dir.path().join("password");
    let destination = dir.path().join("imported.yaml");
    std::fs::write(&source, WHOLE_11).expect("source");
    let run = || {
        transform(
            &s,
            id,
            generation,
            &request(&password_file, None),
            &source,
            &destination,
        )
    };
    for invalid in [
        b"".as_slice(),
        b"\xff",
        b"one\ntwo",
        b"one\rtwo",
        b"one\n\n",
        b"one\r",
    ] {
        std::fs::write(&password_file, invalid).expect("invalid password file");
        assert_eq!(run().unwrap_err().code, ErrorCode::InvalidInput);
        assert!(!destination.exists());
    }
    std::fs::write(&password_file, vec![b'x'; 64 * 1024 + 1]).expect("oversized password file");
    assert_eq!(run().unwrap_err().code, ErrorCode::UnsupportedFile);
    assert!(!destination.exists());
    std::fs::write(&password_file, FIXTURE_PASSWORD).expect("password file");
    std::fs::write(&destination, b"keep-existing").expect("existing destination");
    assert_eq!(run().unwrap_err().code, ErrorCode::FileExists);
    assert_eq!(
        std::fs::read(&destination).expect("existing destination"),
        b"keep-existing"
    );
    std::fs::remove_file(&destination).expect("remove destination");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&source, &destination).expect("symlink");
        assert_eq!(run().unwrap_err().code, ErrorCode::FileExists);
        assert_eq!(std::fs::read(&source).expect("source"), WHOLE_11);
        std::fs::remove_file(&destination).expect("remove symlink");
    }
    s.lock();
    assert_eq!(run().unwrap_err().code, ErrorCode::Locked);
    vault::unlock(&s, &SecretString::from(PASSWORD), None)?;
    assert_eq!(run().unwrap_err().code, ErrorCode::Locked);
    assert!(!destination.exists());
    assert_eq!(std::fs::read(&source).expect("source"), WHOLE_11);
    assert!(
        std::fs::read_dir(dir.path())
            .expect("directory")
            .filter_map(Result::ok)
            .all(|entry| !entry.file_name().to_string_lossy().starts_with(".tmp"))
    );
    Ok(())
}
