use rs_pass_model::{CustomField, CustomFieldId, CustomKind, Note};
use rs_pass_vault::CustomHotpField;

use super::*;

pub(super) fn field(label: &str) -> CustomField {
    CustomField {
        id: Some(CustomFieldId::new_random()),
        label: label.into(),
        kind: CustomKind::Totp,
        value: SecretText::from(URI.to_owned()),
        section: Some("Security".into()),
    }
}

#[test]
fn explicit_custom_selection_preserves_builtin_and_other_custom_fields() -> Result<()> {
    for kind in 0..3 {
        let (fixture, mut vault) = Fixture::new()?;
        let mut original = item(vault.id(), kind == 1, URI);
        if kind == 2 {
            original.kind = ItemKind::Note(Note {
                body: SecretText::from("keep body".to_owned()),
            });
        }
        original.custom = vec![field("Token"), field("Other")];
        let id = original.id;
        let field_id = original.custom[0].id.expect("field ID");
        vault.put(original)?;
        let code = vault.consume_custom_hotp(id, CustomHotpField::Id(field_id))?;
        assert_eq!((code.counter, code.value.expose_secret()), (0, "755224"));
        drop(vault);
        let mut reopened = fixture.unlock()?;
        let stored = reopened.get(id)?;
        assert_eq!(stored.custom[0].id, Some(field_id));
        assert_eq!(stored.custom[0].section.as_deref(), Some("Security"));
        assert!(stored.custom[0].value.expose().contains("counter=1"));
        assert_eq!(stored.custom[1].value.expose(), URI);
        assert_eq!(stored.tags, ["work"]);
        assert_eq!(
            stored.notes.as_ref().map(SecretText::expose),
            Some("keep private note")
        );
        match &stored.kind {
            ItemKind::Note(note) => assert_eq!(note.body.expose(), "keep body"),
            _ => assert_eq!(uri(&stored), URI),
        }
        assert_eq!(reopened.history(id)?.len(), 1);
        let next = reopened.consume_custom_hotp(id, CustomHotpField::Label("Token"))?;
        assert_eq!((next.counter, next.value.expose_secret()), (1, "287082"));
        assert_eq!(
            reopened
                .consume_custom_hotp(id, CustomHotpField::Label("Other"))?
                .counter,
            0
        );
        if kind != 2 {
            assert_eq!(reopened.consume_hotp(id)?.counter, 0);
        }
    }
    Ok(())
}

#[test]
fn custom_selection_checks_latest_identity_kind_and_ambiguity_without_fallback() -> Result<()> {
    let (fixture, mut writer) = Fixture::new()?;
    let mut original = item(writer.id(), true, URI);
    original.custom = vec![field("Token"), field("Other")];
    let id = original.id;
    let field_id = original.custom[0].id.expect("field ID");
    writer.put(original)?;
    let mut stale = fixture.unlock()?;
    let mut changed = writer.get(id)?;
    changed.custom[0].label = "Renamed".into();
    changed.custom.reverse();
    changed.notes = Some(SecretText::from("latest note".to_owned()));
    writer.put(changed)?;
    assert!(matches!(
        stale.consume_custom_hotp(id, CustomHotpField::Label("Token")),
        Err(Error::NoHotp)
    ));
    assert_eq!(
        stale
            .consume_custom_hotp(id, CustomHotpField::Id(field_id))?
            .counter,
        0
    );
    assert_eq!(
        writer.get(id)?.notes.as_ref().map(SecretText::expose),
        Some("latest note")
    );

    let clean = writer.get(id)?;
    for change in 0..6 {
        let mut changed = clean.clone();
        match change {
            0 => changed.custom.retain(|field| field.id != Some(field_id)),
            1 => changed.custom[1].kind = CustomKind::Hidden,
            2 => {
                changed.custom[0].id = Some(field_id);
                changed.custom[0].kind = CustomKind::Hidden;
            }
            3 => {
                changed.custom[0].label = "Renamed".into();
                changed.custom[0].kind = CustomKind::Hidden;
            }
            4 => {
                changed.custom[1].value =
                    SecretText::from(URI.replace("hotp/", "totp/").replace("&counter=0", ""));
            }
            _ => {
                changed.custom[1].value =
                    SecretText::from(URI.replace("counter=0", &format!("counter={}", u64::MAX)));
            }
        }
        writer.put(changed)?;
        let before = writer.history(id)?.len();
        let source = if change == 3 {
            CustomHotpField::Label("Renamed")
        } else {
            CustomHotpField::Id(field_id)
        };
        assert!(stale.consume_custom_hotp(id, source).is_err());
        assert_eq!(writer.history(id)?.len(), before);
        assert_eq!(uri(&writer.get(id)?), URI);
    }
    Ok(())
}

#[test]
fn concurrent_custom_consumers_serialize_the_same_stored_field() -> Result<()> {
    let (fixture, mut first) = Fixture::new()?;
    let mut original = item(first.id(), false, URI);
    original.custom.push(field("Token"));
    let id = original.id;
    first.put(original)?;
    let mut second = fixture.unlock()?;
    let barrier = Arc::new(Barrier::new(2));
    let other = barrier.clone();
    let a = std::thread::spawn(move || {
        barrier.wait();
        first.consume_custom_hotp(id, CustomHotpField::Label("Token"))
    });
    let b = std::thread::spawn(move || {
        other.wait();
        second.consume_custom_hotp(id, CustomHotpField::Label("Token"))
    });
    let mut counters = [
        a.join().expect("first consumer")?.counter,
        b.join().expect("second consumer")?.counter,
    ];
    counters.sort_unstable();
    assert_eq!(counters, [0, 1]);
    let stored = fixture.unlock()?.get(id)?;
    assert_eq!(uri(&stored), URI);
    assert!(stored.custom[0].value.expose().contains("counter=2"));
    Ok(())
}
