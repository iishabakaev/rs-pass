use super::*;
use crate::commands::{items, tests::login};

fn add_login(s: &Session, vault: VaultId, title: &str, password: &str) -> CommandResult<String> {
    let mut input = login(Some(password));
    input.title = title.to_owned();
    items::create_in(s, &input, Some(&vault.to_string()))
}

fn seal(
    s: &Session,
    vault: VaultId,
    value: &serde_json::Value,
    source: &Path,
) -> CommandResult<Vec<u8>> {
    let bytes = s.with_vault_id(vault, |v| {
        rs_pass_devsecrets::encrypt(
            &serde_json::to_vec(value).expect("json"),
            Format::Json,
            &Recipients {
                vault: true,
                users: Vec::new(),
            },
            &VaultRing::new(v),
        )
        .map_err(|e| internal(&e))
    })?;
    std::fs::write(source, &bytes).expect("encrypted source");
    Ok(bytes)
}

fn cross_vault_request() -> Transform {
    let mut request = operation(None, SecretFileAction::Decrypt);
    request.resolve = true;
    request.cross_vault = true;
    request
}

fn open(
    s: &Session,
    selected: VaultId,
    request: &Transform,
    source: &Path,
    destination: &Path,
) -> CommandResult<()> {
    transform(s, selected, s.generation(), request, source, destination)
}

fn assert_refused(result: CommandResult<()>, destination: &Path) {
    let error = result.unwrap_err();
    assert_eq!(error.code, ErrorCode::SecretFileFailed);
    let text = serde_json::to_string(&error).expect("error");
    for private in [
        "rs-pass://",
        "private-inline",
        "private-other",
        "Deploy",
        "Ambiguous",
    ] {
        assert!(!text.contains(private));
    }
    assert!(!destination.exists());
}

#[test]
fn mixed_vault_references_require_separate_permission_and_keep_dash_local() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let selected = personal(&s);
    let other = vaults::add(&s, "Team")?.id.parse().expect("vault id");
    add_login(&s, selected, "Deploy/Prod", "private-selected")?;
    let item = add_login(&s, other, "Deploy/Prod", "private-other")?;
    let literal = "rs-pass://-/missing/password";
    s.with_vault_id(other, |v| {
        let mut stored = v.get(item.parse().expect("item id"))?;
        stored.notes = Some(rs_pass_model::SecretText::from(literal.to_owned()));
        Ok(v.put(stored)?)
    })?;
    let plain = serde_json::json!({
        "inline": "private-inline",
        "selected": "rs-pass://-/Deploy%2FProd/password",
        "other_title": format!("rs-pass://{other}/Deploy%2FProd/password"),
        "other_id": format!("rs-pass://{other}/{item}/password"),
        "literal": format!("rs-pass://{other}/{item}/notes"),
    });
    let source = dir.path().join("mixed.rs-pass.json");
    let destination = dir.path().join("opened.json");
    let sealed = seal(&s, selected, &plain, &source)?;
    let mut request = operation(None, SecretFileAction::Decrypt);
    open(&s, selected, &request, &source, &destination)?;
    let output: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&destination).expect("output")).expect("json");
    assert_eq!(output, plain);
    std::fs::remove_file(&destination).expect("remove output");
    request.resolve = true;
    assert_refused(
        open(&s, selected, &request, &source, &destination),
        &destination,
    );
    request.cross_vault = true;
    open(&s, selected, &request, &source, &destination)?;
    let output: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&destination).expect("output")).expect("json");
    assert_eq!(
        output,
        serde_json::json!({
            "inline": "private-inline", "selected": "private-selected",
            "other_title": "private-other", "other_id": "private-other", "literal": literal,
        })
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
    assert_eq!(std::fs::read(&source).expect("source"), sealed);
    Ok(())
}

#[test]
fn invalid_cross_vault_references_refuse_the_whole_file_without_opening_vaults() -> CommandResult<()>
{
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let selected = personal(&s);
    let other: VaultId = vaults::add(&s, "Team")?.id.parse().expect("vault id");
    let item = add_login(&s, other, "Deploy", "private-other")?;
    add_login(&s, other, "Ambiguous", "first")?;
    add_login(&s, other, "Ambiguous", "second")?;
    let trashed = add_login(&s, other, "Trashed", "never-export")?;
    s.with_vault_id(other, |v| Ok(v.trash(trashed.parse().expect("item id"))?))?;
    let source = dir.path().join("app.rs-pass.json");
    let destination = dir.path().join("opened.json");
    let request = cross_vault_request();
    let full = other.to_string();
    let short = full.get(..8).expect("UUID prefix");
    for reference in [
        format!("rs-pass://{short}/Deploy/password"),
        "rs-pass://Team/Deploy/password".to_owned(),
        format!("rs-pass://{}/Deploy/password", VaultId::new_random()),
        format!("rs-pass://{other}/deploy/password"),
        format!("rs-pass://{other}/Ambiguous/password"),
        format!("rs-pass://{other}/{trashed}/password"),
        format!("rs-pass://{other}/{item}/totp"),
        format!("rs-pass://{other}/{item}/urls"),
        format!("rs-pass://-/{item}/password"),
    ] {
        let plain = serde_json::json!({
            "inline": "private-inline",
            "good": format!("rs-pass://{other}/{item}/password"),
            "bad": reference,
        });
        let sealed = seal(&s, selected, &plain, &source)?;
        assert_refused(
            open(&s, selected, &request, &source, &destination),
            &destination,
        );
        assert_eq!(std::fs::read(&source).expect("source"), sealed);
    }
    seal(
        &s,
        selected,
        &serde_json::json!({"secret": format!("rs-pass://{other}/{item}/password")}),
        &source,
    )?;
    let removed = s.with_account(|a| Ok(a.remove(other).expect("opened vault")))?;
    assert_refused(
        open(&s, selected, &request, &source, &destination),
        &destination,
    );
    s.with_account(|a| {
        a.add(removed);
        Ok(())
    })?;
    vaults::recreate::recreate(&s, other, &SecretString::from(PASSWORD))?;
    assert_refused(
        open(&s, selected, &request, &source, &destination),
        &destination,
    );
    assert_eq!(
        std::fs::read_dir(dir.path())
            .expect("directory")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(".tmp"))
            .count(),
        0
    );
    Ok(())
}

#[test]
fn cross_vault_permission_never_expands_inline_keys_or_survives_an_unlock_change()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let selected = personal(&s);
    let other = vaults::add(&s, "Team")?.id.parse().expect("vault id");
    let item = add_login(&s, other, "Deploy", "private-other")?;
    let plain = serde_json::json!({
        "inline": "private-inline", "reference": format!("rs-pass://{other}/{item}/password"),
    });
    let source = dir.path().join("app.rs-pass.json");
    let destination = dir.path().join("opened.json");
    let request = cross_vault_request();
    let sealed = seal(&s, other, &plain, &source)?;
    assert_refused(
        open(&s, selected, &request, &source, &destination),
        &destination,
    );
    assert_eq!(std::fs::read(&source).expect("source"), sealed);
    let sealed = seal(&s, selected, &plain, &source)?;
    open(&s, selected, &request, &source, &destination)?;
    std::fs::remove_file(&destination).expect("remove output");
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
    assert_eq!(std::fs::read(&source).expect("source"), sealed);
    Ok(())
}

#[test]
fn cross_vault_permission_is_rejected_without_decryption_and_resolution() {
    for action in [
        SecretFileAction::Encrypt,
        SecretFileAction::Rotate,
        SecretFileAction::ImportAnsible,
        SecretFileAction::Decrypt,
    ] {
        for resolve in [false, true] {
            if matches!(action, SecretFileAction::Decrypt) && resolve {
                continue;
            }
            let error = Transform::parse(&SecretFileOptions {
                format: None,
                action,
                recipients: String::new(),
                resolve,
                cross_vault: true,
                editor: None,
                command: None,
            })
            .err()
            .expect("invalid permission");
            assert_eq!(error.code, ErrorCode::InvalidInput);
        }
    }
}
