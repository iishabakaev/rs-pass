use base64ct::{Base64UrlUnpadded, Encoding as _};

use super::*;

fn replacement(format: Option<SecretFileFormat>, users: &[UserPublicKey]) -> Transform {
    Transform::parse(&SecretFileOptions {
        format,
        action: SecretFileAction::ReplaceRecipients,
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
    .expect("explicit replacement roster")
}

pub(super) fn seal(
    s: &Session,
    id: VaultId,
    recipients: &Recipients,
    format: Format,
    plain: &[u8],
) -> CommandResult<Vec<u8>> {
    s.with_vault_id(id, |v| {
        rs_pass_devsecrets::encrypt(plain, format, recipients, &VaultRing::new(v))
            .map_err(|e| internal(&e))
    })
}

pub(super) fn open(
    s: &Session,
    id: VaultId,
    bytes: &[u8],
    format: Format,
) -> CommandResult<Zeroizing<Vec<u8>>> {
    s.with_vault_id(id, |v| {
        rs_pass_devsecrets::decrypt(bytes, format, &VaultRing::new(v), false)
            .map_err(|e| internal(&e))
    })
}

pub(super) fn metadata(bytes: &[u8]) -> Vec<u8> {
    let json: serde_json::Value = serde_json::from_slice(bytes).expect("json");
    Base64UrlUnpadded::decode_vec(json["rs_pass"].as_str().expect("metadata")).expect("base64")
}

pub(super) fn plant_user_with_invalid_wrap(bytes: &[u8], user: &UserPublicKey) -> Vec<u8> {
    let mut json: serde_json::Value = serde_json::from_slice(bytes).expect("json");
    let mut meta = metadata(bytes);
    // V2 metadata: {0: 2, 1: bytes(16), 2: [vault, user], 3: mac}.
    assert_eq!(meta.get(..5), Some([0xa4, 0, 2, 1, 0x50].as_slice()));
    assert_eq!(meta.get(21..23), Some([2, 0x82].as_slice()));
    let key = [user.xwing_bytes(), user.signing().to_bytes().to_vec()].concat();
    let length = u16::try_from(key.len())
        .expect("public key size")
        .to_be_bytes();
    // A valid user identity with an unusable wrapped key must never become an output grant.
    let mut injected = vec![0xa3, 0, 1, 3, 0x59];
    injected.extend_from_slice(&length);
    injected.extend_from_slice(&key);
    injected.extend_from_slice(&[4, 0x41, 0]);
    *meta.get_mut(22).expect("recipient array") = 0x83;
    meta.splice(23..23, injected);
    json["rs_pass"] = serde_json::Value::String(Base64UrlUnpadded::encode_string(&meta));
    serde_json::to_vec(&json).expect("json")
}

pub(super) fn assert_private_output(destination: &Path) {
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
    assert!(destination.exists());
}

#[test]
fn replacement_refuses_tampered_v2_and_reencrypts_valid_source_for_only_explicit_recipients()
-> CommandResult<()> {
    let directories: Vec<_> = (0..4)
        .map(|_| tempfile::tempdir().expect("tempdir"))
        .collect();
    let sessions: Vec<_> = directories.iter().map(session).collect();
    for owner in &sessions {
        vault::create(owner, &SecretString::from(PASSWORD))?;
    }
    let [s, old, attacker, added] = sessions.as_slice() else {
        unreachable!("four sessions");
    };
    let selected = personal(s);
    let key = |owner: &Session| owner.with_vault(|v| Ok(v.user_public_key()?));
    let added_key = key(added)?;
    let plain = br#"{"secret":"private-replacement","ref":"rs-pass://-/absent/password"}"#;
    let original = seal(
        s,
        selected,
        &Recipients {
            vault: true,
            users: vec![key(old)?],
        },
        Format::Json,
        plain,
    )?;
    let planted = plant_user_with_invalid_wrap(&original, &key(attacker)?);
    assert_eq!(
        rs_pass_devsecrets::recipients(&planted, Format::Json)
            .expect("roster")
            .len(),
        3
    );
    let source = directories[0].path().join("app.rs-pass.json");
    let destination = directories[0].path().join("replaced.json");
    let request = replacement(None, &[added_key]);
    let run = || transform(s, selected, s.generation(), &request, &source, &destination);
    std::fs::write(&source, &planted).expect("source");
    let failure = run().unwrap_err();
    assert_eq!(failure.code, ErrorCode::SecretFileFailed);
    let error = serde_json::to_string(&failure).expect("error");
    assert!(!error.contains("private-replacement"));
    assert!(!error.contains("rs-pass://"));
    assert!(!destination.exists());
    assert_eq!(std::fs::read(&source).expect("unchanged source"), planted);
    assert!(open(old, personal(old), &planted, Format::Json).is_err());

    std::fs::write(&source, &original).expect("restore authenticated source");
    run()?;
    let result = std::fs::read(&destination).expect("output");
    let roster = rs_pass_devsecrets::recipients(&result, Format::Json).expect("roster");
    assert!(
        matches!(roster.as_slice(), [RecipientInfo::Vault { vault, .. }, RecipientInfo::User { .. }] if *vault == selected)
    );
    let before: serde_json::Value = serde_json::from_slice(&original).expect("json");
    let after: serde_json::Value = serde_json::from_slice(&result).expect("json");
    assert_ne!(before["secret"], after["secret"]);
    assert_eq!(before["ref"], after["ref"]);
    assert_ne!(metadata(&original).get(5..21), metadata(&result).get(5..21));
    for owner in [s, added] {
        let opened = open(owner, personal(owner), &result, Format::Json)?;
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&opened).expect("json"),
            serde_json::from_slice::<serde_json::Value>(plain).expect("json")
        );
    }
    for owner in [old, attacker] {
        assert!(open(owner, personal(owner), &result, Format::Json).is_err());
    }
    assert!(open(old, personal(old), &original, Format::Json).is_ok());
    assert_private_output(&destination);
    assert_eq!(std::fs::read(&source).expect("source"), original);
    Ok(())
}

#[test]
fn user_only_input_can_move_to_explicit_vault_with_no_retained_user_recipients() -> CommandResult<()>
{
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let original_vault = personal(&s);
    let selected = vaults::add(&s, "Deployment")?.id.parse().expect("vault id");
    let user = s.with_vault(|v| Ok(v.user_public_key()?))?;
    let plain = b"\x00\xffprivate binary";
    let bytes = seal(
        &s,
        original_vault,
        &Recipients {
            vault: false,
            users: vec![user],
        },
        Format::Binary,
        plain,
    )?;
    let source = dir.path().join("source.bin");
    let destination = dir.path().join("replaced.bin");
    std::fs::write(&source, &bytes).expect("source");
    let request = replacement(Some(SecretFileFormat::Binary), &[]);
    transform(
        &s,
        selected,
        s.generation(),
        &request,
        &source,
        &destination,
    )?;
    let result = std::fs::read(&destination).expect("output");
    assert!(matches!(
        rs_pass_devsecrets::recipients(&result, Format::Binary).expect("roster").as_slice(),
        [RecipientInfo::Vault { vault, .. }] if *vault == selected
    ));
    assert_eq!(
        open(&s, selected, &result, Format::Binary)?.as_slice(),
        plain
    );
    assert!(open(&s, original_vault, &result, Format::Binary).is_err());
    assert_private_output(&destination);
    assert_eq!(std::fs::read(&source).expect("source"), bytes);
    Ok(())
}

#[test]
fn replacement_refuses_bad_input_overwrite_and_changed_unlock_without_partial_output()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let selected = personal(&s);
    let other = vaults::add(&s, "Other")?.id.parse().expect("vault id");
    let bytes = seal(
        &s,
        selected,
        &Recipients {
            vault: true,
            users: Vec::new(),
        },
        Format::Json,
        br#"{"secret":"private-replacement"}"#,
    )?;
    let source = dir.path().join("source.json");
    let destination = dir.path().join("replaced.json");
    let request = replacement(None, &[]);
    let run =
        |id, destination: &Path| transform(&s, id, s.generation(), &request, &source, destination);
    std::fs::write(&source, &bytes).expect("source");
    assert_eq!(
        run(other, &destination).unwrap_err().code,
        ErrorCode::SecretFileFailed
    );
    assert!(!destination.exists());
    let mut tampered: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    tampered["extra"] = serde_json::Value::String("rs-pass://-/absent/password".to_owned());
    std::fs::write(&source, serde_json::to_vec(&tampered).expect("json")).expect("tampered source");
    let failure = run(selected, &destination).unwrap_err();
    assert_eq!(failure.code, ErrorCode::SecretFileFailed);
    let error = serde_json::to_string(&failure).expect("error");
    assert!(!error.contains("private-replacement"));
    assert!(!error.contains("rs-pass://"));
    assert!(!destination.exists());
    std::fs::write(&source, &bytes).expect("restore source");
    assert_eq!(
        run(selected, &source).unwrap_err().code,
        ErrorCode::FileExists
    );
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&source, &destination).expect("symlink");
        assert_eq!(
            run(selected, &destination).unwrap_err().code,
            ErrorCode::FileExists
        );
        assert!(destination.is_symlink());
        std::fs::remove_file(&destination).expect("remove symlink");
    }
    let generation = s.generation();
    s.lock();
    vault::unlock(&s, &SecretString::from(PASSWORD), None)?;
    assert_eq!(
        transform(&s, selected, generation, &request, &source, &destination)
            .unwrap_err()
            .code,
        ErrorCode::Locked
    );
    assert!(!destination.exists());
    assert_eq!(std::fs::read(&source).expect("source"), bytes);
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
fn replacement_validates_full_explicit_roster_and_never_permits_reference_resolution() {
    let keys: Vec<_> = (0..17)
        .map(|_| {
            rs_pass_crypto::UserKeyset::generate()
                .expect("keyset")
                .public_key()
                .expect("public key")
                .to_text()
        })
        .collect();
    let first = keys.first().expect("key");
    let uppercase = format!(
        "rspk1-{}",
        first.trim_start_matches("rspk1-").to_ascii_uppercase()
    );
    for (recipients, resolve, cross_vault) in [
        ("private-invalid-key".to_owned(), false, false),
        (format!("{first}\n{uppercase}"), false, false),
        (keys.join("\n"), false, false),
        (String::new(), true, false),
        (String::new(), false, true),
        (String::new(), true, true),
    ] {
        let error = Transform::parse(&SecretFileOptions {
            format: None,
            action: SecretFileAction::ReplaceRecipients,
            recipients,
            resolve,
            cross_vault,
            editor: None,
            command: None,
        })
        .err()
        .expect("invalid options");
        assert_eq!(error, ErrorCode::InvalidInput.into());
    }
}
