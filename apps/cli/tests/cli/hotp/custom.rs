use rs_pass_crypto::SecretKey;
use rs_pass_model::{CustomKind, ItemId};
use secrecy::SecretString;

use super::*;
use crate::PASSWORD;

fn unlock(vault: &Vault) -> rs_pass_vault::Vault {
    let key = SecretKey::parse(&vault.secret_key).expect("Secret Key");
    rs_pass_vault::Vault::unlock(&vault.path, &SecretString::from(PASSWORD), &key).expect("unlock")
}

fn add_note(vault: &Vault) -> ItemId {
    let id = vault.out(
        &["add", "note", "--title", "Custom", "--custom", "Token:totp"],
        &["keep body", "", RFC],
    );
    id.trim().parse().expect("new item ID")
}

#[test]
fn custom_code_requires_selection_and_persists_by_exact_label_and_uuid() {
    let vault = Vault::init();
    let id = add_note(&vault);
    for args in [
        vec!["hotp", "Custom", "--consume"],
        vec!["hotp", "Custom", "--consume", "--custom-field", "token"],
        vec!["hotp", "Custom", "--consume", "--custom-field", " Token "],
        vec!["hotp", "Custom", "--consume", "--custom-field", "Missing"],
    ] {
        vault
            .cmd(&args, &[])
            .assert()
            .code(1)
            .stdout("")
            .stderr(predicate::str::contains(SECRET).not());
    }
    vault
        .cmd(&["get", "Custom"], &[])
        .assert()
        .success()
        .stdout(predicate::str::contains(SECRET).not());
    assert_eq!(
        vault.out(
            &["hotp", "Custom", "--consume", "--custom-field", "Token"],
            &[]
        ),
        "755224\n"
    );
    let field_id = unlock(&vault).get(id).expect("item").custom[0]
        .id
        .expect("field ID")
        .to_string();
    let output = vault.out(
        &[
            "hotp",
            "Custom",
            "--consume",
            "--custom-field-id",
            &field_id,
            "--json",
        ],
        &[],
    );
    let json: serde_json::Value = serde_json::from_str(&output).expect("JSON");
    assert_eq!(json, serde_json::json!({"code":"287082", "counter":"1"}));
    let stored = unlock(&vault).get(id).expect("item");
    assert!(stored.custom[0].value.expose().contains("counter=2"));
    assert!(stored.notes.is_none());
}

#[test]
fn duplicate_or_wrong_kind_custom_fields_never_fall_back_to_login_hotp() {
    let vault = Vault::init();
    add(&vault, "login", "Login", RFC);
    vault.out(&["edit", "Login", "--custom", "Token:totp"], &[RFC]);
    let mut lib = unlock(&vault);
    let id = lib
        .search("Login", rs_pass_vault::Scope::Active)
        .expect("search")[0]
        .id;
    let clean = lib.get(id).expect("item");
    let field_id = clean.custom[0].id.expect("field ID").to_string();
    for duplicate in [false, true] {
        let mut changed = clean.clone();
        if duplicate {
            changed.custom.push(changed.custom[0].clone());
            changed.custom[1].kind = CustomKind::Hidden;
        } else {
            changed.custom[0].kind = CustomKind::Hidden;
        }
        lib.put(changed).expect("save");
        let before = lib.history(id).expect("history").len();
        for (flag, value) in [
            ("--custom-field", "Token"),
            ("--custom-field-id", field_id.as_str()),
        ] {
            vault
                .cmd(&["hotp", "Login", "--consume", flag, value], &[])
                .assert()
                .code(1)
                .stdout("")
                .stderr(predicate::str::contains(SECRET).not());
        }
        assert_eq!(lib.history(id).expect("history").len(), before);
    }
    assert_eq!(vault.out(&["hotp", "Login", "--consume"], &[]), "755224\n");
}

#[test]
fn malformed_or_conflicting_selectors_fail_before_unlock_without_echoing_values() {
    for (flag, value) in [
        ("--custom-field", ""),
        ("--custom-field-id", "short"),
        ("--custom-field-id", RFC),
    ] {
        bare()
            .args(["hotp", "Stored", "--consume", flag, value])
            .assert()
            .code(2)
            .stdout("")
            .stderr(predicate::str::contains(SECRET).not());
    }
    bare()
        .args([
            "hotp",
            "Stored",
            "--consume",
            "--custom-field",
            "Token",
            "--custom-field-id",
            "00000000-0000-0000-0000-000000000000",
        ])
        .assert()
        .code(2)
        .stdout("");
}
