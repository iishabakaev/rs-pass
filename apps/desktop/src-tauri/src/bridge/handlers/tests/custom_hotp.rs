use rs_pass_bridge::{CustomHotpSource, ErrorCode, SyncSummary};
use rs_pass_model::{CustomField, CustomFieldId, CustomKind, ItemId, ItemKind, SecretText};
use rs_pass_vault::Vault;
use secrecy::SecretString;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{call, github_login, new_vault, pair};
use crate::state::Session;

const URI: &str = "otpauth://hotp/test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0";

fn field(id: CustomFieldId, label: &str, kind: CustomKind) -> CustomField {
    CustomField {
        id: Some(id),
        label: label.to_owned(),
        kind,
        value: SecretText::from(URI.to_owned()),
        section: None,
    }
}

pub(super) fn add(session: &Session, note: bool) -> (String, CustomFieldId) {
    let id = github_login(session);
    let selected = CustomFieldId::new_random();
    session
        .with_item_vault(id.parse().expect("id"), |v| {
            let mut item = v.get(id.parse().expect("id"))?;
            if note {
                item.kind = ItemKind::Note(rs_pass_model::Note {
                    body: SecretText::from("body".to_owned()),
                });
            } else if let ItemKind::Login(login) = &mut item.kind {
                login.totp = Some(SecretText::from(URI.to_owned()));
            }
            item.custom = vec![field(selected, "Exact Label", CustomKind::Totp)];
            v.put(item)?;
            Ok(())
        })
        .expect("custom field");
    (id, selected)
}

pub(super) fn consume(
    session: &Session,
    id: &str,
    source: CustomHotpSource,
    copy: impl FnOnce(Zeroizing<String>, std::time::Duration) -> crate::error::CommandResult<()>,
) -> Result<Value, ErrorCode> {
    let ctx = super::super::Ctx {
        session,
        ask_pairing: &|_, _| None,
        focus_app: &|| {},
        reauth_needed: &|| {},
        sync_now: &|| Ok(SyncSummary::default()),
        conn: 1,
        ask_agent: &|_| crate::agents::Approval::Deny,
        wait_unlock: &|| false,
        lock_app: &|| {},
        dispatch_fill: &|_, _, _, _| false,
    };
    let answer = super::super::consume_custom_hotp(&ctx, id, source, copy)?;
    Ok(serde_json::from_slice(&answer(9).expect("encode")).expect("json"))
}

#[test]
fn browser_custom_id_follows_latest_field_and_commits_before_native_delivery() {
    let (_dir, session) = new_vault();
    pair(&session, 1, true);
    let (id, selected) = add(&session, false);
    let listed = call(
        &session,
        false,
        json!({"id":2,"method":"suggest","params":{"url":"https://github.com/login"}}),
    );
    let row = &listed["result"]["items"][0];
    assert_eq!(row["has_hotp"], true);
    assert_eq!(
        row["custom_hotps"],
        json!([{"label":"Exact Label","source":{"id":selected.to_string()}}])
    );
    let source: CustomHotpSource =
        serde_json::from_value(row["custom_hotps"][0]["source"].clone()).expect("source");
    assert!(
        !listed.to_string().contains("secret=")
            && !listed.to_string().contains("counter=")
            && !listed.to_string().contains("755224")
    );
    session
        .with_item_vault(id.parse().expect("id"), |v| {
            let mut item = v.get(id.parse().expect("id"))?;
            item.custom[0].label = "Renamed".to_owned();
            item.custom.insert(
                0,
                field(CustomFieldId::new_random(), "Other", CustomKind::Totp),
            );
            v.put(item)?;
            Ok(())
        })
        .expect("rename/reorder");
    let result = consume(&session, &id, source.clone(), |value, delay| {
        assert_eq!(value.as_str(), "755224");
        assert_eq!(
            delay.as_secs(),
            u64::from(session.settings().clipboard_clear_seconds)
        );
        let vault_id = Vault::peek_id(&session.vault_path)?;
        let key = session.key_store.load(vault_id)?.expect("stored key");
        let reader = Vault::unlock(
            &session.vault_path,
            &SecretString::from("correct horse battery"),
            &key,
        )?;
        let item = reader.get(id.parse().expect("id"))?;
        assert_eq!(crate::item_view::totp_source(&item)?.expose(), URI);
        assert_eq!(item.custom[0].value.expose(), URI);
        assert_eq!(item.custom[1].label, "Renamed");
        assert!(item.custom[1].value.expose().ends_with("counter=1"));
        Ok(())
    })
    .expect("consume");
    assert_eq!(result, json!({"id":9,"result":null}));
    assert_eq!(
        consume(&session, &id, source, |value, _| {
            assert_eq!(value.as_str(), "287082");
            Err(crate::error::ErrorCode::Internal.into())
        })
        .err(),
        Some(ErrorCode::Internal)
    );
    session
        .with_item_vault(id.parse().expect("id"), |v| {
            assert!(
                v.get(id.parse().expect("id"))?.custom[1]
                    .value
                    .expose()
                    .ends_with("counter=2")
            );
            Ok(())
        })
        .expect("committed failure");
}

#[test]
fn browser_custom_note_search_is_copy_only_and_exact_label_has_no_builtin_fallback() {
    let (_dir, session) = new_vault();
    pair(&session, 1, true);
    let (id, _) = add(&session, true);
    let listed = call(
        &session,
        false,
        json!({"id":2,"method":"search","params":{"query":"GitHub"}}),
    );
    let row = &listed["result"]["items"][0];
    assert_eq!(row["kind"], "note");
    assert!(row["match"].is_null());
    assert!(row.get("has_hotp").is_none());
    assert_eq!(row["custom_hotps"][0]["label"], "Exact Label");
    for source in [
        CustomHotpSource::Label("exact label".to_owned()),
        CustomHotpSource::Label(" Exact Label".to_owned()),
        CustomHotpSource::Label(String::new()),
        CustomHotpSource::Id(URI.to_owned()),
    ] {
        assert_eq!(
            consume(&session, &id, source, |_, _| panic!(
                "invalid selector must not copy"
            ))
            .err(),
            Some(ErrorCode::NotFound)
        );
    }
    consume(
        &session,
        &id,
        CustomHotpSource::Label("Exact Label".to_owned()),
        |value, _| {
            assert_eq!(value.as_str(), "755224");
            Ok(())
        },
    )
    .expect("exact label");
    let fill = call(
        &session,
        false,
        json!({"id":3,"method":"fill","params":{"id":id,"url":"https://github.com/login"}}),
    );
    assert_eq!(fill["error"]["code"], "url_mismatch");
}

#[test]
fn browser_custom_hotp_checks_pairing_guard_ambiguity_trash_and_lock_before_consuming() {
    let (_dir, session) = new_vault();
    let (id, selected) = add(&session, false);
    let source = CustomHotpSource::Id(selected.to_string());
    let unpaired = call(
        &session,
        false,
        json!({"id":2,"method":"consume_custom_hotp","params":{"id":id,"source":{"id":selected.to_string()}},"token":null}),
    );
    assert_eq!(unpaired["error"]["code"], "not_paired");
    pair(&session, 1, true);
    for _ in 0..rs_pass_vault::guard::MAX_DISTINCT_PER_SESSION {
        assert_eq!(
            session.guard.check_session(ItemId::new_random()),
            rs_pass_vault::guard::Verdict::Allow
        );
    }
    assert_eq!(
        consume(&session, &id, source.clone(), |_, _| panic!("guarded")).err(),
        Some(ErrorCode::ReauthRequired)
    );
    session.guard.reset();
    session
        .with_item_vault(id.parse().expect("id"), |v| {
            let mut item = v.get(id.parse().expect("id"))?;
            item.custom
                .push(field(selected, "Exact Label", CustomKind::Hidden));
            v.put(item)?;
            Ok(())
        })
        .expect("duplicate across kinds");
    let listed = call(
        &session,
        false,
        json!({"id":3,"method":"search","params":{"query":"GitHub"}}),
    );
    assert!(listed["result"]["items"][0].get("custom_hotps").is_none());
    for selector in [
        source.clone(),
        CustomHotpSource::Label("Exact Label".to_owned()),
    ] {
        assert_eq!(
            consume(&session, &id, selector, |_, _| panic!("ambiguous")).err(),
            Some(ErrorCode::NotFound)
        );
    }
    session
        .with_item_vault(id.parse().expect("id"), |v| {
            let item = v.get(id.parse().expect("id"))?;
            assert_eq!(item.custom[0].value.expose(), URI);
            assert_eq!(crate::item_view::totp_source(&item)?.expose(), URI);
            v.trash(id.parse().expect("id"))?;
            Ok(())
        })
        .expect("unchanged and trash");
    assert_eq!(
        consume(&session, &id, source.clone(), |_, _| panic!("trash")).err(),
        Some(ErrorCode::NotFound)
    );
    session.lock();
    assert_eq!(
        consume(&session, &id, source, |_, _| panic!("locked")).err(),
        Some(ErrorCode::Locked)
    );
    let listed = call(
        &session,
        false,
        json!({"id":4,"method":"search","params":{"query":"GitHub"}}),
    );
    for row in listed["result"]["items"].as_array().expect("rows") {
        assert!(row.get("custom_hotps").is_none());
    }
}
