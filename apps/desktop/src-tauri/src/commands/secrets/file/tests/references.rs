use super::*;
use crate::commands::{items, tests::login};

#[test]
fn decrypt_resolves_only_when_requested_and_refuses_any_unresolved_or_tampered_file()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let selected: VaultId = vaults::add(&s, "Deployment")?.id.parse().expect("vault id");
    let mut input = login(Some("resolved-secret"));
    input.title = "CI/Deploy".to_owned();
    let item = items::create_in(&s, &input, Some(&selected.to_string()))?;
    let reference = format!("rs-pass://{selected}/CI%2FDeploy/password");
    let source = dir.path().join("source.json");
    let encrypted = dir.path().join("app.rs-pass.json");
    let destination = dir.path().join("opened.json");
    let plain = serde_json::json!({"inline": "inline-secret", "reference": reference});
    std::fs::write(&source, serde_json::to_vec(&plain).expect("json")).expect("source");
    transform(
        &s,
        selected,
        s.generation(),
        &operation(None, SecretFileAction::Encrypt),
        &source,
        &encrypted,
    )?;
    let bytes = std::fs::read(&encrypted).expect("encrypted");
    let mut request = operation(None, SecretFileAction::Decrypt);
    let run = |request: &Transform| {
        transform(
            &s,
            selected,
            s.generation(),
            request,
            &encrypted,
            &destination,
        )
    };
    run(&request)?;
    let output: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&destination).expect("output")).expect("json");
    assert_eq!(output, plain);
    std::fs::remove_file(&destination).expect("remove");
    request.resolve = true;
    run(&request)?;
    let output: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&destination).expect("output")).expect("json");
    assert_eq!(
        output,
        serde_json::json!({"inline": "inline-secret", "reference": "resolved-secret"})
    );
    assert_eq!(std::fs::read(&encrypted).expect("source"), bytes);
    std::fs::remove_file(&destination).expect("remove");

    let mut tampered: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
    tampered["reference"] = "rs-pass://-/missing-private-reference/password".into();
    std::fs::write(&encrypted, serde_json::to_vec(&tampered).expect("json")).expect("tamper");
    let error = run(&request).unwrap_err();
    assert_eq!(error.code, ErrorCode::SecretFileFailed);
    assert!(
        !serde_json::to_string(&error)
            .expect("error")
            .contains("private-reference")
    );
    assert!(!destination.exists());
    std::fs::write(&encrypted, &bytes).expect("restore");
    s.with_vault_id(selected, |v| Ok(v.trash(item.parse().expect("item id"))?))?;
    assert_eq!(run(&request).unwrap_err().code, ErrorCode::SecretFileFailed);
    assert!(!destination.exists());
    assert_eq!(std::fs::read(&encrypted).expect("source"), bytes);
    Ok(())
}

#[test]
fn resolving_on_encrypt_or_rotate_is_refused_before_pickers() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    for action in [SecretFileAction::Encrypt, SecretFileAction::Rotate] {
        let result = Transform::parse(&SecretFileOptions {
            format: None,
            action,
            recipients: String::new(),
            resolve: true,
            cross_vault: false,
            editor: None,
            command: None,
        });
        assert_eq!(
            result.err().expect("invalid action").code,
            ErrorCode::InvalidInput
        );
    }
    Ok(())
}

#[test]
fn indexed_references_write_one_stored_value_or_refuse_the_entire_destination() -> CommandResult<()>
{
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let selected = personal(&s);
    let mut input = login(Some("inline-password"));
    input.title = "Deployment".to_owned();
    input.fields.insert(
        "urls".to_owned(),
        crate::item_view::FieldValue::List(vec![
            "https://first.example".to_owned(),
            "https://deploy.example/private".to_owned(),
        ]),
    );
    items::create(&s, &input)?;
    let source = dir.path().join("source.json");
    let destination = dir.path().join("opened.json");
    let mut decrypt = operation(None, SecretFileAction::Decrypt);
    decrypt.resolve = true;
    for (index, field) in ["urls%5B1%5D", "urls[2]"].into_iter().enumerate() {
        let plain = serde_json::json!({
            "inline": "inline-secret",
            "first": "rs-pass://-/Deployment/urls[0]",
            "selected": format!("rs-pass://-/Deployment/{field}"),
        });
        std::fs::write(&source, serde_json::to_vec(&plain).expect("json")).expect("source");
        let encrypted = dir.path().join(format!("sealed-{index}.json"));
        transform(
            &s,
            selected,
            s.generation(),
            &operation(None, SecretFileAction::Encrypt),
            &source,
            &encrypted,
        )?;
        let bytes = std::fs::read(&encrypted).expect("encrypted");
        let result = transform(
            &s,
            selected,
            s.generation(),
            &decrypt,
            &encrypted,
            &destination,
        );
        if index == 0 {
            result?;
            let output: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&destination).expect("output"))
                    .expect("json");
            assert_eq!(
                output,
                serde_json::json!({
                    "inline": "inline-secret",
                    "first": "https://first.example",
                    "selected": "https://deploy.example/private",
                })
            );
            std::fs::remove_file(&destination).expect("remove");
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.code, ErrorCode::SecretFileFailed);
            let error = serde_json::to_string(&error).expect("error");
            for private in ["Deployment", "urls[2]", "inline-secret", "deploy.example"] {
                assert!(!error.contains(private));
            }
            assert!(!destination.exists());
        }
        assert_eq!(std::fs::read(&encrypted).expect("source"), bytes);
    }
    Ok(())
}

#[test]
fn custom_label_references_refuse_the_entire_destination_on_ambiguity_or_one_time_codes()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let selected = personal(&s);
    let mut input = login(Some("stored-password"));
    input.title = "Deployment".to_owned();
    input.custom = serde_json::from_value(serde_json::json!([
        {"label": "API/Key[0]", "kind": "hidden", "value": "custom-secret"},
        {"label": "Release", "kind": "text", "section": "First", "value": "first-secret"},
        {"label": "Release", "kind": "hidden", "section": "Second", "value": "second-secret"},
        {"label": "OTP", "kind": "totp", "value": "never-export-this-seed"},
    ]))
    .expect("custom fields");
    items::create(&s, &input)?;
    let source = dir.path().join("source.json");
    let destination = dir.path().join("opened.json");
    let mut decrypt = operation(None, SecretFileAction::Decrypt);
    decrypt.resolve = true;
    for (index, field) in ["API%2FKey%5B0%5D", "Release", "OTP"]
        .into_iter()
        .enumerate()
    {
        let plain = serde_json::json!({
            "inline": "inline-secret",
            "valid": "rs-pass://-/Deployment/custom-label:API%2FKey[0]",
            "selected": format!("rs-pass://-/Deployment/custom-label:{field}"),
        });
        std::fs::write(&source, serde_json::to_vec(&plain).expect("json")).expect("source");
        let encrypted = dir.path().join(format!("custom-{index}.json"));
        transform(
            &s,
            selected,
            s.generation(),
            &operation(None, SecretFileAction::Encrypt),
            &source,
            &encrypted,
        )?;
        let bytes = std::fs::read(&encrypted).expect("encrypted");
        let result = transform(
            &s,
            selected,
            s.generation(),
            &decrypt,
            &encrypted,
            &destination,
        );
        if index == 0 {
            result?;
            let output: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&destination).expect("output"))
                    .expect("json");
            assert_eq!(
                output,
                serde_json::json!({
                    "inline": "inline-secret", "valid": "custom-secret", "selected": "custom-secret",
                })
            );
            std::fs::remove_file(&destination).expect("remove");
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.code, ErrorCode::SecretFileFailed);
            let error = serde_json::to_string(&error).expect("error");
            for private in [
                "Deployment",
                "Release",
                "OTP",
                "custom-label",
                "inline-secret",
                "custom-secret",
                "first-secret",
                "second-secret",
                "never-export-this-seed",
            ] {
                assert!(!error.contains(private));
            }
            assert!(!destination.exists());
        }
        assert_eq!(std::fs::read(&encrypted).expect("source"), bytes);
    }
    Ok(())
}
