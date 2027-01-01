//! Local dev-secret references: exact scope, stored scalar fields and byte budgets.

use rs_pass_model::{
    CustomField, CustomFieldId, CustomKind, Item, ItemId, ItemKind, Login, Note, SecretText,
    SshKey, Timestamp, Totp, UrlMatch, UrlRule, VaultId,
};
use rs_pass_vault::{Error, Result, Vault};
use secrecy::SecretString;

fn vault() -> Result<(tempfile::TempDir, Vault)> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let (vault, _) = Vault::create_for_tests(
        &dir.path().join("vault.rspass"),
        &SecretString::from("correct horse"),
    )?;
    Ok((dir, vault))
}

fn item(title: &str, kind: ItemKind) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id: VaultId::new_random(),
        title: title.into(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(1),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind,
    }
}

fn login(title: &str, password: &str) -> Item {
    item(
        title,
        ItemKind::Login(Login {
            username: Some("deploy".into()),
            password: Some(SecretText::from(password.to_owned())),
            ..Login::default()
        }),
    )
}

fn check(vault: &Vault, reference: &str, max_bytes: usize, expected: Option<&str>) -> Result<()> {
    let value = vault.read_reference(reference, max_bytes)?;
    assert_eq!(value.as_deref().map(String::as_str), expected);
    Ok(())
}

#[test]
fn references_require_exact_unique_active_items_in_the_selected_vault() -> Result<()> {
    let (_dir, mut vault) = vault()?;
    let first = login("CI/Deploy", "first-value");
    let id = first.id;
    vault.put(first)?;
    for reference in [
        format!("rs-pass://-/{id}/password"),
        format!("rs-pass://{}/CI%2FDeploy/password", vault.id()),
        "rs-pass://-/CI%2FDeploy/%70assword".to_owned(),
    ] {
        check(&vault, &reference, 64, Some("first-value"))?;
    }
    for reference in [
        format!("rs-pass://{}/{id}/password", VaultId::new_random()),
        format!("rs-pass://{}/{id}/password", &vault.id().to_string()[..8]),
        format!("rs-pass://-/{}/password", &id.to_string()[..8]),
        format!("rs-pass://-/{}/password", ItemId::new_random()),
        "rs-pass://-/ci%2Fdeploy/password".to_owned(),
        "rs-pass://-/Deploy/password".to_owned(),
        "rs-pass://-/CI%2FDeploy/Password".to_owned(),
        "rs-pass://-/CI%2FDeploy/password/extra".to_owned(),
        "rs-pass://-/CI%2FDeploy".to_owned(),
        "rs-pass://-/CI%2FDeploy/%FF".to_owned(),
        "rs-pass:///CI%2FDeploy/password".to_owned(),
        "rs-pass://-//password".to_owned(),
        "rs-pass://-/CI%2FDeploy/".to_owned(),
    ] {
        check(&vault, &reference, 64, None)?;
    }

    let second = login("CI/Deploy", "second-value");
    vault.put(second)?;
    check(&vault, "rs-pass://-/CI%2FDeploy/password", 64, None)?;
    check(
        &vault,
        &format!("rs-pass://-/{id}/password"),
        64,
        Some("first-value"),
    )?;
    vault.trash(id)?;
    check(&vault, &format!("rs-pass://-/{id}/password"), 64, None)?;
    check(
        &vault,
        "rs-pass://-/CI%2FDeploy/password",
        64,
        Some("second-value"),
    )?;
    Ok(())
}

#[test]
fn scalar_fields_use_stable_custom_ids_and_refuse_ambiguous_or_one_time_code_fields() -> Result<()>
{
    let (_dir, mut vault) = vault()?;
    let mut deployment = login("Deployment", "stored-password");
    deployment.notes = Some(SecretText::from("stored-notes".to_owned()));
    if let ItemKind::Login(login) = &mut deployment.kind {
        login.totp = Some(SecretText::from(
            "otpauth://totp/Test?secret=JBSWY3DP".to_owned(),
        ));
    }
    let custom_id = CustomFieldId::new_random();
    let code_id = CustomFieldId::new_random();
    let duplicate_id = CustomFieldId::new_random();
    for (id, label, kind, value) in [
        (custom_id, "API/Key", CustomKind::Hidden, "custom-value"),
        (code_id, "Code", CustomKind::Totp, "never-export-this-seed"),
        (duplicate_id, "First", CustomKind::Text, "first"),
        (duplicate_id, "Second", CustomKind::Hidden, "second"),
    ] {
        deployment.custom.push(CustomField {
            label: label.into(),
            kind,
            value: SecretText::from(value.to_owned()),
            section: None,
            id: Some(id),
        });
    }
    vault.put(deployment)?;
    for (field, expected) in [
        ("username".to_owned(), Some("deploy")),
        ("password".to_owned(), Some("stored-password")),
        ("notes".to_owned(), Some("stored-notes")),
        (format!("custom:{custom_id}"), Some("custom-value")),
        (format!("custom:{code_id}"), None),
        (format!("custom:{duplicate_id}"), None),
        (format!("custom:{}", CustomFieldId::new_random()), None),
        ("custom:0".to_owned(), None),
        ("API%2FKey".to_owned(), None),
        ("totp".to_owned(), None),
        ("urls".to_owned(), None),
        ("missing".to_owned(), None),
    ] {
        check(
            &vault,
            &format!("rs-pass://-/Deployment/{field}"),
            64,
            expected,
        )?;
    }
    Ok(())
}

#[test]
fn note_body_and_notes_resolve_while_standalone_one_time_code_seeds_do_not() -> Result<()> {
    let (_dir, mut vault) = vault()?;
    let mut note = item(
        "Runbook",
        ItemKind::Note(Note {
            body: SecretText::from("note-body".to_owned()),
        }),
    );
    note.notes = Some(SecretText::from("note-notes".to_owned()));
    vault.put(note)?;
    check(&vault, "rs-pass://-/Runbook/body", 64, Some("note-body"))?;
    check(&vault, "rs-pass://-/Runbook/notes", 64, Some("note-notes"))?;
    vault.put(item(
        "One-time code",
        ItemKind::Totp(Totp {
            uri: SecretText::from("never-export-this-seed".to_owned()),
            issuer: None,
            account: None,
        }),
    ))?;
    for field in ["uri", "totp", "password"] {
        check(
            &vault,
            &format!("rs-pass://-/One-time%20code/{field}"),
            64,
            None,
        )?;
    }
    Ok(())
}

#[test]
fn reference_budget_counts_utf8_bytes_accepts_empty_strings_and_keeps_nested_text_literal()
-> Result<()> {
    let (_dir, mut vault) = vault()?;
    let password = "пароль🔑";
    let mut deployment = login("Deployment", password);
    if let ItemKind::Login(login) = &mut deployment.kind {
        login.username = Some(String::new());
    }
    vault.put(deployment)?;
    check(
        &vault,
        "rs-pass://-/Deployment/password",
        password.len(),
        Some(password),
    )?;
    check(
        &vault,
        "rs-pass://-/Deployment/password",
        password.len() - 1,
        None,
    )?;
    check(&vault, "rs-pass://-/Deployment/username", 0, Some(""))?;
    check(&vault, "rs-pass://-/Deployment/notes", 64, None)?;

    let nested = "rs-pass://-/Deployment/password";
    vault.put(login("Literal", nested))?;
    check(
        &vault,
        "rs-pass://-/Literal/password",
        nested.len(),
        Some(nested),
    )?;
    Ok(())
}

#[test]
fn indexed_references_read_one_stored_url_or_host_from_the_current_local_order() -> Result<()> {
    let (_dir, mut vault) = vault()?;
    let mut deployment = login("Deployment", "stored-password");
    let id = deployment.id;
    if let ItemKind::Login(login) = &mut deployment.kind {
        login.urls = vec![
            UrlMatch {
                url: "https://deploy.example/private?key=literal".into(),
                rule: UrlRule::Never,
            },
            UrlMatch {
                url: "^https://staging\\.example/.*$".into(),
                rule: UrlRule::Regex,
            },
        ];
    }
    vault.put(deployment)?;
    check(
        &vault,
        "rs-pass://-/Deployment/urls[0]",
        128,
        Some("https://deploy.example/private?key=literal"),
    )?;
    check(
        &vault,
        &format!("rs-pass://{}/{id}/urls%5B1%5D", vault.id()),
        128,
        Some("^https://staging\\.example/.*$"),
    )?;
    vault.put(item(
        "SSH",
        ItemKind::SshKey(SshKey {
            private_key: SecretText::from("private-key".to_owned()),
            public_key: String::new(),
            fingerprint: String::new(),
            algorithm: "ed25519".into(),
            passphrase: None,
            hosts: vec!["deploy.example".into(), "*.staging.example".into()],
        }),
    ))?;
    check(
        &vault,
        "rs-pass://-/SSH/hosts[0]",
        64,
        Some("deploy.example"),
    )?;
    check(
        &vault,
        "rs-pass://-/SSH/hosts[1]",
        64,
        Some("*.staging.example"),
    )?;
    check(&vault, "rs-pass://-/SSH/hosts", 64, None)?;
    check(&vault, "rs-pass://-/SSH/hosts[2]", 64, None)?;

    let mut reordered = vault.get(id)?;
    if let ItemKind::Login(login) = &mut reordered.kind {
        login.urls.reverse();
    }
    vault.put(reordered)?;
    check(
        &vault,
        "rs-pass://-/Deployment/urls[0]",
        128,
        Some("^https://staging\\.example/.*$"),
    )?;
    vault.trash(id)?;
    check(&vault, &format!("rs-pass://-/{id}/urls[0]"), 128, None)?;
    Ok(())
}

#[test]
fn indexed_references_refuse_invalid_selectors_and_apply_the_scalar_byte_budget() -> Result<()> {
    let (_dir, mut vault) = vault()?;
    let unicode = "https://пример.рф/🔑";
    let nested = "rs-pass://-/Deployment/password";
    let mut deployment = login("Deployment", "stored-password");
    if let ItemKind::Login(login) = &mut deployment.kind {
        login.urls = ["", unicode, nested]
            .into_iter()
            .map(|url| UrlMatch {
                url: url.into(),
                rule: UrlRule::Exact,
            })
            .collect();
        login.totp = Some(SecretText::from("never-export-this-seed".to_owned()));
    }
    vault.put(deployment)?;
    check(&vault, "rs-pass://-/Deployment/urls[0]", 0, Some(""))?;
    check(
        &vault,
        "rs-pass://-/Deployment/urls[1]",
        unicode.len(),
        Some(unicode),
    )?;
    check(
        &vault,
        "rs-pass://-/Deployment/urls[1]",
        unicode.len() - 1,
        None,
    )?;
    check(
        &vault,
        "rs-pass://-/Deployment/urls[2]",
        nested.len(),
        Some(nested),
    )?;
    for field in [
        "urls",
        "urls[]",
        "urls[-1]",
        "urls[+0]",
        "urls[00]",
        "urls[01]",
        "urls[ 0]",
        "urls[0 ]",
        "urls[０]",
        "urls[0x0]",
        "urls[3]",
        "urls[0][0]",
        "urls[0]tail",
        "urls[999999999999999999999999999999999999999999]",
        "Urls[0]",
        "password[0]",
        "username[0]",
        "totp[0]",
        "hosts[0]",
        "missing[0]",
    ] {
        check(
            &vault,
            &format!("rs-pass://-/Deployment/{field}"),
            128,
            None,
        )?;
    }
    vault.put(login("Empty", "password"))?;
    check(&vault, "rs-pass://-/Empty/urls[0]", 128, None)?;
    Ok(())
}

#[test]
fn custom_labels_are_exact_literal_selectors_with_bounded_values_and_no_rename_fallback()
-> Result<()> {
    let (_dir, mut vault) = vault()?;
    let mut deployment = login("Deployment", "built-in-password");
    let id = deployment.id;
    let unicode = "пароль🔑";
    let nested = "rs-pass://-/Deployment/password";
    for (label, kind, value) in [
        ("API/Key", CustomKind::Hidden, unicode),
        (" API/Key ", CustomKind::Text, "with-spaces"),
        ("ключ:prod[0]", CustomKind::Url, "brackets-are-literal"),
        ("password", CustomKind::Hidden, "custom-password"),
        ("Empty", CustomKind::Text, ""),
        ("Nested", CustomKind::Hidden, nested),
    ] {
        deployment.custom.push(CustomField {
            label: label.into(),
            kind,
            value: SecretText::from(value.to_owned()),
            section: None,
            id: None,
        });
    }
    vault.put(deployment)?;
    for (field, budget, expected) in [
        ("custom-label:API%2FKey", unicode.len(), Some(unicode)),
        ("custom-label:API%2FKey", unicode.len() - 1, None),
        ("custom-label:%20API%2FKey%20", 64, Some("with-spaces")),
        (
            "custom-label:ключ:prod[0]",
            64,
            Some("brackets-are-literal"),
        ),
        (
            "custom-label:ключ:prod%5B0%5D",
            64,
            Some("brackets-are-literal"),
        ),
        ("custom-label:password", 64, Some("custom-password")),
        ("password", 64, Some("built-in-password")),
        ("custom-label:Empty", 0, Some("")),
        ("custom-label:Nested", nested.len(), Some(nested)),
        ("custom-label:api%2FKey", 64, None),
        ("custom-label:API%252FKey", 64, None),
        ("custom-label:API%2FKey%20", 64, None),
        ("custom-label:ключ:prod", 64, None),
        ("API%2FKey", 64, None),
    ] {
        check(
            &vault,
            &format!("rs-pass://-/{id}/{field}"),
            budget,
            expected,
        )?;
    }
    let mut renamed = vault.get(id)?;
    let custom = renamed.custom.first_mut().expect("API/Key field");
    let custom_id = custom.id.expect("stored custom id");
    custom.label = "Renamed".into();
    vault.put(renamed)?;
    check(
        &vault,
        &format!("rs-pass://-/{id}/custom-label:API%2FKey"),
        64,
        None,
    )?;
    check(
        &vault,
        &format!("rs-pass://-/{id}/custom-label:Renamed"),
        64,
        Some(unicode),
    )?;
    check(
        &vault,
        &format!("rs-pass://-/{id}/custom:{custom_id}"),
        64,
        Some(unicode),
    )?;
    Ok(())
}

#[test]
fn custom_labels_refuse_ambiguity_one_time_codes_and_other_selector_namespaces() -> Result<()> {
    let (_dir, mut vault) = vault()?;
    let mut deployment = login("Deployment", "built-in-password");
    let id = deployment.id;
    let custom_id = CustomFieldId::new_random();
    for (label, kind, section, field_id) in [
        ("", CustomKind::Hidden, None, None),
        ("Duplicate", CustomKind::Text, Some("First"), None),
        ("Duplicate", CustomKind::Hidden, Some("Second"), None),
        ("Mixed", CustomKind::Text, None, None),
        ("Mixed", CustomKind::Totp, None, None),
        ("OTP", CustomKind::Totp, None, None),
        ("Credential", CustomKind::Hidden, None, Some(custom_id)),
    ] {
        deployment.custom.push(CustomField {
            label: label.into(),
            kind,
            value: SecretText::from("never-export-this-value".to_owned()),
            section: section.map(str::to_owned),
            id: field_id,
        });
    }
    vault.put(deployment)?;
    for field in [
        "custom-label:".to_owned(),
        "custom-label:Duplicate".to_owned(),
        "custom-label:Mixed".to_owned(),
        "custom-label:OTP".to_owned(),
        "custom-label:username".to_owned(),
        format!("custom-label:{custom_id}"),
        "custom:Credential".to_owned(),
        "Custom-label:Credential".to_owned(),
        "custom-label:Missing".to_owned(),
    ] {
        check(&vault, &format!("rs-pass://-/{id}/{field}"), 64, None)?;
    }
    Ok(())
}
