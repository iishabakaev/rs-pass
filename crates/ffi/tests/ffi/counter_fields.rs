use rs_pass_ffi::{CredentialKind, FfiError, ProviderCounterField, counter_code_destination};
use rs_pass_model::{CustomField, CustomFieldId, CustomKind, ItemKind, Note, SecretText, Totp};
use rs_pass_vault::Vault;

use crate::{Account, TestResult, login, web};

const HOTP: &str = "otpauth://hotp/Fixture?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0";

fn field() -> CustomField {
    CustomField {
        id: Some(CustomFieldId::new_random()),
        label: "Backup token".into(),
        kind: CustomKind::Totp,
        value: SecretText::from(HOTP.to_owned()),
        section: None,
    }
}

#[test]
fn manual_codes_require_the_chosen_field_and_current_destination() -> TestResult {
    let mut site = login("Matched", "https://example.com", "alice", "pw");
    site.custom.push(field());
    let mut other = login("Other site", "https://other.test", "bob", "pw");
    other.custom.push(field());
    let mut token = login("Standalone", "", "", "");
    token.kind = ItemKind::Totp(Totp {
        uri: SecretText::from(HOTP.to_owned()),
        issuer: None,
        account: Some("alice".into()),
    });
    let mut note = login("Note", "", "", "");
    note.kind = ItemKind::Note(Note {
        body: SecretText::from("fixture".to_owned()),
    });
    note.custom.push(field());
    let account = Account::with(vec![site, other, token, note])?;
    let unlocked = account.unlocked()?;
    let target = web("https://example.com/session?private=query");
    assert_eq!(
        counter_code_destination(&target).as_deref(),
        Some("https://example.com")
    );
    assert!(
        unlocked
            .other_counter_codes(&web("file:///tmp/example"))
            .is_err()
    );
    assert_eq!(unlocked.counter_code_suggestions(&target)?, []);
    let choices = unlocked.other_counter_codes(&target)?;
    assert_eq!(
        choices.iter().map(|s| s.title.as_str()).collect::<Vec<_>>(),
        ["Matched", "Note", "Standalone"]
    );
    assert!(
        choices
            .iter()
            .all(|s| s.kind == CredentialKind::CounterCode && s.counter_field.is_some())
    );
    for entry in &choices {
        let field = entry.counter_field.as_ref().expect("manual source");
        let code =
            unlocked.consume_selected_hotp(&entry.vault_id, &entry.item_id, &target, field)?;
        assert_eq!(code.code, "755224");
    }
    let matched = &choices[0];
    let selected = matched.counter_field.as_ref().expect("custom selection");
    assert!(
        unlocked
            .consume_selected_hotp(
                &matched.vault_id,
                &matched.item_id,
                &target,
                &ProviderCounterField::Standalone
            )
            .is_err()
    );
    let mut writer = Vault::unlock_with_key(
        &std::path::Path::new(account.data()).join("vault.rspass"),
        &rs_pass_crypto::Kek::from_bytes(&account.kek),
    )?;
    let id = matched.item_id.parse()?;
    let mut changed = writer.get(id)?;
    if let ItemKind::Login(login) = &mut changed.kind {
        login.urls[0].url = "https://other.test".into();
    }
    writer.put(changed)?;
    let before = writer.history(id)?.len();
    assert!(matches!(
        unlocked.consume_selected_hotp(&matched.vault_id, &matched.item_id, &target, selected),
        Err(FfiError::NoMatch)
    ));
    assert_eq!(writer.history(id)?.len(), before);
    assert!(
        writer.get(id)?.custom[0]
            .value
            .expose()
            .ends_with("counter=1")
    );
    Ok(())
}
