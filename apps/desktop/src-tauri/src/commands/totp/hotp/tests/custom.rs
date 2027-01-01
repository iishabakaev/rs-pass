use rs_pass_model::{CustomField, CustomFieldId, CustomKind, ItemId, SecretText};
use rs_pass_vault::{CustomHotpField, Vault};
use secrecy::SecretString;

use super::{PASSWORD, URI, input, items, session, vault};
use crate::error::{CommandResult, ErrorCode};
use crate::item_view::{self, CustomHotpSource, Kind};
use crate::state::Session;

fn add(s: &Session, fields: Vec<CustomField>) -> CommandResult<ItemId> {
    let id = items::create(s, &input(Kind::Login, URI))?;
    let key = item_view::parse_id(&id)?;
    s.with_item_vault(key, |v| {
        let mut item = v.get(key)?;
        item.custom = fields;
        v.put(item)?;
        Ok(())
    })?;
    Ok(key)
}

fn field(id: Option<CustomFieldId>, label: &str, kind: CustomKind) -> CustomField {
    CustomField {
        id,
        label: label.to_owned(),
        kind,
        value: SecretText::from(URI.to_owned()),
        section: Some("Security".to_owned()),
    }
}

#[test]
fn custom_copy_commits_selected_id_after_reorder_without_exposing_or_changing_other_sources()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let selected = CustomFieldId::new_random();
    let key = add(&s, vec![field(Some(selected), "Old", CustomKind::Totp)])?;
    let detail = items::get(&s, &key.to_string())?;
    let available = super::super::authority(&s, key)?;
    assert!(
        matches!(&available.custom[..], [CustomHotpSource::Id(id)] if id == &selected.to_string())
    );
    let json = serde_json::to_string(&detail).expect("masked details");
    assert!(!json.contains("secret=") && !json.contains("counter=") && !json.contains("755224"));
    assert!(detail.custom[0].value.is_none());
    let source = detail.custom[0].hotp.as_ref().expect("custom HOTP source");
    assert!(matches!(source, CustomHotpSource::Id(id) if id == &selected.to_string()));
    s.with_item_vault(key, |v| {
        let mut item = v.get(key)?;
        item.custom[0].label = "Renamed".to_owned();
        item.custom.insert(
            0,
            field(Some(CustomFieldId::new_random()), "Other", CustomKind::Totp),
        );
        v.put(item)?;
        Ok(())
    })?;
    super::super::consume_from_and_copy(&s, key, Some(source.parse()?), |code, delay| {
        assert_eq!(code.as_str(), "755224");
        assert_eq!(
            delay.as_secs(),
            u64::from(s.settings().clipboard_clear_seconds)
        );
        let vault_id = Vault::peek_id(&s.vault_path)?;
        let secret_key = s.key_store.load(vault_id)?.expect("stored key");
        let reader = Vault::unlock(&s.vault_path, &SecretString::from(PASSWORD), &secret_key)?;
        let stored = reader.get(key)?;
        assert_eq!(item_view::totp_source(&stored)?.expose(), URI);
        assert_eq!(stored.custom[0].value.expose(), URI);
        assert_eq!(stored.custom[1].label, "Renamed");
        assert!(stored.custom[1].value.expose().ends_with("counter=1"));
        Ok(())
    })?;
    Ok(())
}

#[test]
fn legacy_exact_label_copy_failure_keeps_committed_counter_without_fallback_or_retry()
-> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let key = add(&s, vec![field(None, "Exact Label", CustomKind::Totp)])?;
    let detail = items::get(&s, &key.to_string())?;
    // Vault updates assign IDs; remove it from the source snapshot to exercise legacy views.
    let mut legacy = s.with_item_vault(key, |v| Ok(v.get(key)?))?;
    legacy.custom[0].id = None;
    let view = item_view::detail(&legacy, String::new());
    assert!(
        matches!(&view.custom[0].hotp, Some(CustomHotpSource::Label(label)) if label == "Exact Label")
    );
    let source = CustomHotpField::Label("Exact Label");
    let failed = super::super::consume_from_and_copy(&s, key, Some(source), |code, _| {
        assert_eq!(code.as_str(), "755224");
        Err(ErrorCode::Internal.into())
    })
    .unwrap_err();
    assert_eq!(failed.code, ErrorCode::Internal);
    super::super::consume_from_and_copy(&s, key, Some(source), |code, _| {
        assert_eq!(code.as_str(), "287082");
        Ok(())
    })?;
    for label in ["exact label", " Exact Label", ""] {
        assert!(
            super::super::consume_from_and_copy(
                &s,
                key,
                Some(CustomHotpField::Label(label)),
                |_, _| panic!("must not copy")
            )
            .is_err()
        );
    }
    assert!(detail.hotp, "built-in remains independently available");
    s.with_item_vault(key, |v| {
        let stored = v.get(key)?;
        assert_eq!(item_view::totp_source(&stored)?.expose(), URI);
        assert!(stored.custom[0].value.expose().ends_with("counter=2"));
        Ok(())
    })?;
    Ok(())
}

#[test]
fn ambiguous_wrong_kind_and_stale_custom_controls_never_copy() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let duplicate = CustomFieldId::new_random();
    let fields = vec![
        field(Some(duplicate), "Same", CustomKind::Totp),
        field(Some(duplicate), "Same", CustomKind::Hidden),
        field(None, "Same", CustomKind::Totp),
    ];
    let key = add(&s, fields)?;
    let mut stored = s.with_item_vault(key, |v| Ok(v.get(key)?))?;
    stored.custom[2].id = None;
    assert!(
        item_view::detail(&stored, String::new())
            .custom
            .iter()
            .all(|f| f.hotp.is_none())
    );
    for source in [
        CustomHotpField::Id(duplicate),
        CustomHotpField::Label("Same"),
    ] {
        let denied = super::super::consume_from_and_copy(&s, key, Some(source), |_, _| {
            panic!("must not copy")
        })
        .unwrap_err();
        assert_eq!(denied.code, ErrorCode::NotFound);
    }
    s.with_item_vault(key, |v| {
        v.trash(key)?;
        Ok(())
    })?;
    assert!(
        super::super::consume_from_and_copy(
            &s,
            key,
            Some(CustomHotpField::Id(duplicate)),
            |_, _| panic!("trash must not copy")
        )
        .is_err()
    );
    s.lock();
    let denied = super::super::consume_from_and_copy(
        &s,
        key,
        Some(CustomHotpField::Id(duplicate)),
        |_, _| panic!("locked must not copy"),
    )
    .unwrap_err();
    assert_eq!(denied.code, ErrorCode::Locked);
    for source in [
        CustomHotpSource::Id(URI.to_owned()),
        CustomHotpSource::Label(String::new()),
    ] {
        let error = source.parse().unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        assert!(
            !serde_json::to_string(&error)
                .expect("safe error")
                .contains("secret=")
        );
    }
    Ok(())
}

#[test]
fn standalone_and_custom_counters_have_independent_availability() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let key = item_view::parse_id(&items::create(&s, &input(Kind::Totp, URI))?)?;
    let live = CustomFieldId::new_random();
    s.with_item_vault(key, |v| {
        let mut item = v.get(key)?;
        let mut full = field(Some(CustomFieldId::new_random()), "full", CustomKind::Totp);
        full.value = SecretText::from(URI.replace("counter=0", "counter=18446744073709551615"));
        item.custom = vec![full, field(Some(live), "live", CustomKind::Totp)];
        Ok(v.put(item)?)
    })?;
    let available = super::super::authority(&s, key)?;
    assert!(available.current && available.primary);
    assert!(matches!(&available.custom[..], [CustomHotpSource::Id(id)] if id == &live.to_string()));
    assert_eq!(items::history(&s, &key.to_string())?.len(), 1);
    Ok(())
}
