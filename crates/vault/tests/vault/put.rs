//! Rules `Vault::put` applies on save: password history, custom field ids, passkeys kept.

use rs_pass_model::{
    CustomField, CustomKind, Item, ItemId, ItemKind, Login, Passkey, SecretBytes, SecretText,
    Timestamp, VaultId,
};
use rs_pass_vault::{Error, Result, Scope, Vault};
use secrecy::SecretString;

fn vault() -> Result<(tempfile::TempDir, Vault)> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let (vault, _) = Vault::create_for_tests(
        &dir.path().join("vault.rspass"),
        &SecretString::from("correct horse"),
    )?;
    Ok((dir, vault))
}

fn login(password: Option<&str>) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id: VaultId::new_random(),
        title: "Mail".into(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(1),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind: ItemKind::Login(Login {
            password: password.map(|p| SecretText::from(p.to_owned())),
            ..Login::default()
        }),
    }
}

fn set_password(item: &mut Item, password: Option<&str>) {
    if let ItemKind::Login(l) = &mut item.kind {
        l.password = password.map(|p| SecretText::from(p.to_owned()));
    }
}

fn history(item: &Item) -> Vec<String> {
    match &item.kind {
        ItemKind::Login(l) => l
            .password_history
            .iter()
            .map(|e| e.password.expose().to_owned())
            .collect(),
        _ => Vec::new(),
    }
}

#[test]
fn put_records_replaced_and_cleared_passwords_once() -> Result<()> {
    let (_dir, mut vault) = vault()?;
    let mut item = login(Some("first"));
    let id = item.id;
    vault.put(item.clone())?;

    vault.put(item.clone())?;
    assert_eq!(history(&vault.get(id)?), Vec::<String>::new());

    set_password(&mut item, Some("second"));
    vault.put(item.clone())?;
    let mut stored = vault.get(id)?;
    assert_eq!(history(&stored), ["first"]);

    set_password(&mut stored, None);
    vault.put(stored)?;
    assert_eq!(history(&vault.get(id)?), ["first", "second"]);
    Ok(())
}

#[test]
fn put_gives_custom_fields_ids_and_keeps_them() -> Result<()> {
    let (_dir, mut vault) = vault()?;
    let mut item = login(None);
    item.custom.push(CustomField {
        label: "PIN".into(),
        kind: CustomKind::Hidden,
        value: SecretText::from("1234".to_owned()),
        section: None,
        id: None,
    });
    let id = item.id;
    vault.put(item)?;
    let stored = vault.get(id)?;
    let field_id = stored.custom.first().and_then(|c| c.id);
    assert!(field_id.is_some());

    vault.put(stored)?;
    assert_eq!(vault.get(id)?.custom.first().and_then(|c| c.id), field_id);
    Ok(())
}

#[test]
fn login_with_passkey_round_trips_and_lists_rp_id() -> Result<()> {
    let (_dir, mut vault) = vault()?;
    let mut item = login(None);
    if let ItemKind::Login(l) = &mut item.kind {
        l.passkeys.push(Passkey {
            rp_id: "passkeys.example".into(),
            user_handle: vec![7; 8],
            user_name: "alice".into(),
            user_display_name: None,
            credential_id: vec![1; 16],
            private_key: SecretBytes::from(vec![42; 32]),
            sign_count: 5,
            created: Timestamp(3),
            discoverable: true,
        });
    }
    let id = item.id;
    vault.put(item)?;

    let ItemKind::Login(stored) = vault.get(id)?.kind else {
        panic!("stored item is not a login");
    };
    let [passkey] = stored.passkeys.as_slice() else {
        panic!("passkey lost on save");
    };
    assert_eq!(passkey.private_key.expose(), [42; 32]);
    assert_eq!(passkey.sign_count, 5);
    assert_eq!(passkey.user_handle, [7; 8]);

    let listed = vault.list(Scope::Active)?;
    let rp_ids: Vec<&str> = listed
        .iter()
        .flat_map(|t| t.passkeys.iter().map(|p| p.rp_id.as_str()))
        .collect();
    assert_eq!(rp_ids, ["passkeys.example"]);
    assert_eq!(vault.search("passkeys.example", Scope::Active)?.len(), 1);
    Ok(())
}

#[test]
fn history_is_capped_newest_kept() -> Result<()> {
    let (_dir, mut vault) = vault()?;
    let mut item = login(Some("p0"));
    item.vault_id = vault.id();
    let id = item.id;
    vault.put(item.clone())?;
    for i in 1..=40 {
        item = vault.get(id)?;
        set_password(&mut item, Some(&format!("p{i}")));
        vault.put(item.clone())?;
    }
    let current = vault.get(id)?;
    let passwords = history(&current);
    assert_eq!(passwords.len(), rs_pass_model::PASSWORD_HISTORY);
    assert_eq!(passwords.last().map(String::as_str), Some("p39"));
    assert_eq!(passwords.first().map(String::as_str), Some("p20"));
    // 32 revisions kept: the current one and 31 earlier.
    assert_eq!(vault.history(id)?.len(), 31);
    Ok(())
}
