use rs_pass_bridge::{ErrorCode, SyncSummary};
use rs_pass_model::{ItemId, ItemKind, SecretText};
use rs_pass_vault::{Role, Vault};
use secrecy::SecretString;
use serde_json::json;
use zeroize::Zeroizing;

use super::{call, github_login, new_vault, pair};
use crate::state::Session;

const URI: &str = "otpauth://hotp/GitHub:octo?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=7";
const PAGE: &str = "https://github.com/login";

fn set_uri(session: &Session, id: &str, uri: &str) {
    let id = id.parse().expect("id");
    session
        .with_item_vault(id, |vault| {
            let mut item = vault.get(id)?;
            match &mut item.kind {
                ItemKind::Login(login) => login.totp = Some(SecretText::from(uri.to_owned())),
                ItemKind::Totp(otp) => otp.uri = SecretText::from(uri.to_owned()),
                _ => unreachable!("OTP item"),
            }
            Ok(vault.put(item)?)
        })
        .expect("save URI");
}

fn standalone(session: &Session, uri: &str) -> String {
    let id = github_login(session);
    session
        .with_item_vault(id.parse().expect("id"), |v| {
            let mut item = v.get(id.parse().expect("id"))?;
            item.kind = ItemKind::Totp(rs_pass_model::Totp {
                uri: SecretText::from(uri.to_owned()),
                issuer: None,
                account: None,
            });
            Ok(v.put(item)?)
        })
        .expect("standalone");
    id
}

#[test]
fn hotp_login_fills_password_without_consuming_or_advertising_a_time_code() {
    let (_dir, session) = new_vault();
    pair(&session, 1, true);
    let id = github_login(&session);
    set_uri(&session, &id, URI);
    for request in [
        json!({"id": 2, "method": "suggest", "params": {"url": PAGE}}),
        json!({"id": 3, "method": "search", "params": {"query": "GitHub"}}),
    ] {
        let response = call(&session, false, request);
        let suggestion = &response["result"]["items"][0];
        assert_eq!(suggestion["has_password"], true);
        assert_eq!(suggestion["has_totp"], false);
        assert_eq!(suggestion["has_hotp"], true);
    }
    let fill = call(
        &session,
        false,
        json!({"id": 4, "method": "fill", "params": {"id": id, "url": PAGE}}),
    );
    assert_eq!(fill["result"]["username"], "octo");
    assert_eq!(fill["result"]["password"], "s3cret");
    assert!(fill["result"]["totp"].is_null());
    session
        .with_item_vault(id.parse().expect("id"), |vault| {
            let item = vault.get(id.parse().expect("id"))?;
            let ItemKind::Login(login) = item.kind else {
                unreachable!("login")
            };
            assert_eq!(login.totp.as_ref().map(SecretText::expose), Some(URI));
            Ok(())
        })
        .expect("stored URI");
}

#[test]
fn malformed_otp_still_refuses_browser_fill() {
    let (_dir, session) = new_vault();
    pair(&session, 1, true);
    let id = github_login(&session);
    for uri in [
        "otpauth://totp/GitHub?secret=INVALID*SEED",
        "otpauth://hotp/GitHub?secret=INVALID*SEED&counter=7",
    ] {
        set_uri(&session, &id, uri);
        let fill = call(
            &session,
            false,
            json!({"id": 2, "method": "fill", "params": {"id": id, "url": PAGE}}),
        );
        assert_eq!(fill["error"]["code"], "internal");
        assert!(fill.get("result").is_none_or(serde_json::Value::is_null));
        assert!(!fill.to_string().contains("INVALID*SEED"));
    }
}

fn consume(
    session: &Session,
    id: &str,
    copy: impl FnOnce(Zeroizing<String>, std::time::Duration) -> crate::error::CommandResult<()>,
) -> Result<serde_json::Value, ErrorCode> {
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
    let answer = super::super::consume_hotp(&ctx, id, copy)?;
    Ok(serde_json::from_slice(&answer(9).expect("encode")).expect("json"))
}

fn stored_uri(session: &Session, id: &str) -> String {
    session
        .with_item_vault(id.parse().expect("id"), |v| {
            Ok(
                crate::item_view::totp_source(&v.get(id.parse().expect("id"))?)?
                    .expose()
                    .to_owned(),
            )
        })
        .expect("stored URI")
}

#[test]
fn explicit_browser_hotp_copies_after_commit_and_returns_no_code() {
    let (_dir, session) = new_vault();
    let id = github_login(&session);
    set_uri(&session, &id, &URI.replace("counter=7", "counter=0"));
    let separate = standalone(&session, &URI.replace("counter=7", "counter=0"));
    for id in [id, separate] {
        let result = consume(&session, &id, |value, delay| {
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
            assert!(
                crate::item_view::totp_source(&item)?
                    .expose()
                    .ends_with("counter=1")
            );
            Ok(())
        })
        .expect("consume");
        assert_eq!(result, json!({"id":9,"result":null}));
        let failed = consume(&session, &id, |value, _| {
            assert_eq!(value.as_str(), "287082");
            Err(crate::error::ErrorCode::Internal.into())
        });
        assert_eq!(failed.err(), Some(ErrorCode::Internal));
        assert!(stored_uri(&session, &id).ends_with("counter=2"));
    }
}

#[test]
fn browser_hotp_requires_pairing_and_session_guard_before_consumption() {
    let (_dir, session) = new_vault();
    let id = github_login(&session);
    set_uri(&session, &id, URI);
    let request = json!({"id":2, "method":"consume_hotp", "params":{"id":id}, "token":null});
    assert_eq!(
        call(&session, false, request.clone())["error"]["code"],
        "not_paired"
    );
    pair(&session, 1, true);
    for _ in 0..rs_pass_vault::guard::MAX_DISTINCT_PER_SESSION {
        assert_eq!(
            session.guard.check_session(ItemId::new_random()),
            rs_pass_vault::guard::Verdict::Allow
        );
    }
    assert_eq!(
        consume(&session, &id, |_, _| panic!("guarded must not copy")).err(),
        Some(ErrorCode::ReauthRequired)
    );
    assert_eq!(stored_uri(&session, &id), URI);
    session.guard.reset();
    let passive = json!({"id":3, "method":"copy", "params":{"id":id,"field":"totp"}});
    assert_eq!(call(&session, false, passive)["error"]["code"], "not_found");
    assert_eq!(stored_uri(&session, &id), URI);
    session.lock();
    assert_eq!(
        consume(&session, &id, |_, _| panic!("locked must not copy")).err(),
        Some(ErrorCode::Locked)
    );
    let result = call(
        &session,
        false,
        json!({"id":4,"method":"suggest","params":{"url":PAGE}}),
    );
    assert!(result["result"]["items"][0].get("has_hotp").is_none());
}

#[test]
fn browser_hotp_refuses_trash_missing_and_nonconsumable_uris() {
    let (_dir, session) = new_vault();
    let id = github_login(&session);
    let separate = standalone(&session, URI);
    for id in [id, separate] {
        for uri in [
            "otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP",
            "otpauth://hotp/GitHub?secret=INVALID*SEED&counter=7",
            "otpauth://hotp/GitHub?secret=JBSWY3DPEHPK3PXP&counter=18446744073709551615",
        ] {
            set_uri(&session, &id, uri);
            assert!(consume(&session, &id, |_, _| panic!("unavailable must not copy")).is_err());
            assert_eq!(stored_uri(&session, &id), uri);
        }
        set_uri(&session, &id, URI);
        session
            .with_item_vault(id.parse().expect("id"), |v| {
                Ok(v.trash(id.parse().expect("id"))?)
            })
            .expect("trash");
        for id in [id, ItemId::new_random().to_string()] {
            assert_eq!(
                consume(&session, &id, |_, _| panic!("missing must not copy")).err(),
                Some(ErrorCode::NotFound)
            );
        }
    }
}

#[test]
fn viewer_browser_lists_hide_hotp_and_cannot_consume() {
    let (_owner_dir, owner) = new_vault();
    let (id, custom) = super::custom_hotp::add(&owner, false);
    set_uri(&owner, &id, URI);
    let separate = standalone(&owner, URI);
    let (_viewer_dir, viewer) = new_vault();
    let key = viewer
        .with_vault(|v| Ok(v.member_key()))
        .expect("viewer key");
    let folder = tempfile::tempdir().expect("sync folder");
    let shared_id = owner
        .with_vault(|v| {
            v.sync_attach(folder.path())?;
            v.share(key, Role::Viewer)?;
            v.sync_now()?;
            Ok(v.id())
        })
        .expect("share");
    crate::commands::sharing::join(&viewer, shared_id, |account, kek, path| {
        account.join_shared(kek, folder.path(), path)
    })
    .expect("join viewer");
    pair(&viewer, 1, true);
    let listed = call(
        &viewer,
        false,
        json!({"id":2,"method":"search","params":{"query":"GitHub"}}),
    );
    for id in [id, separate] {
        let row = listed["result"]["items"]
            .as_array()
            .expect("rows")
            .iter()
            .find(|row| row["id"] == id)
            .expect("shared item");
        assert!(row.get("has_hotp").is_none());
        assert!(row.get("custom_hotps").is_none());
        assert_eq!(
            super::custom_hotp::consume(
                &viewer,
                &id,
                rs_pass_bridge::CustomHotpSource::Id(custom.to_string()),
                |_, _| panic!("viewer custom must not copy")
            )
            .err(),
            Some(ErrorCode::ReadOnly)
        );
        assert_eq!(
            consume(&viewer, &id, |_, _| panic!("viewer must not copy")).err(),
            Some(ErrorCode::ReadOnly)
        );
        assert_eq!(stored_uri(&viewer, &id), URI);
    }
}

#[test]
fn standalone_hotp_search_is_copy_only_and_passive_requests_never_consume() {
    let (_dir, session) = new_vault();
    pair(&session, 1, true);
    let id = standalone(&session, URI);
    let listed = call(
        &session,
        false,
        json!({
            "id":2,"method":"search","params":{"query":"GitHub", "url":PAGE}
        }),
    );
    let row = &listed["result"]["items"][0];
    assert_eq!(row["id"], id);
    assert_eq!(row["kind"], "totp");
    assert_eq!(row["has_hotp"], true);
    assert_eq!(row["has_totp"], false);
    assert_eq!(row["has_password"], false);
    assert!(row["username"].is_null());
    assert!(row["match"].is_null());
    assert!(!listed.to_string().contains("GEZDGNBV"));
    assert!(!listed.to_string().contains("counter="));
    let suggestions = call(
        &session,
        false,
        json!({
            "id":3,"method":"suggest","params":{"url":PAGE}
        }),
    );
    assert_eq!(suggestions["result"]["items"], json!([]));
    for (method, params, error) in [
        ("fill", json!({"id":id,"url":PAGE}), "url_mismatch"),
        (
            "fill",
            json!({"id":id,"url":PAGE,"add_site":true}),
            "not_found",
        ),
        ("copy", json!({"id":id,"field":"totp"}), "not_found"),
    ] {
        let answer = call(
            &session,
            false,
            json!({"id":4,"method":method,"params":params}),
        );
        assert_eq!(answer["error"]["code"], error);
        assert!(answer.get("result").is_none_or(serde_json::Value::is_null));
    }
    assert_eq!(stored_uri(&session, &id), URI);
}

#[test]
fn locked_standalone_hotp_is_neither_listed_nor_consumed() {
    let (_dir, session) = new_vault();
    pair(&session, 1, true);
    let id = standalone(&session, URI);
    session.lock();
    let locked = call(
        &session,
        false,
        json!({
            "id":5,"method":"search","params":{"query":"GitHub"}
        }),
    );
    assert_eq!(locked["result"]["items"], json!([]));
    assert_eq!(
        consume(&session, &id, |_, _| panic!("locked must not copy")).err(),
        Some(ErrorCode::Locked)
    );
}

#[test]
fn standalone_time_codes_and_custom_hotp_do_not_advertise_or_consume_builtin_hotp() {
    let (_dir, session) = new_vault();
    pair(&session, 1, true);
    let time = standalone(&session, "otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP");
    let custom = github_login(&session);
    session
        .with_item_vault(custom.parse().expect("id"), |v| {
            let mut item = v.get(custom.parse().expect("id"))?;
            item.kind = ItemKind::Note(rs_pass_model::Note {
                body: SecretText::from(URI.to_owned()),
            });
            item.custom.push(rs_pass_model::CustomField {
                label: "counter code".to_owned(),
                kind: rs_pass_model::CustomKind::Totp,
                value: SecretText::from(URI.to_owned()),
                section: None,
                id: None,
            });
            Ok(v.put(item)?)
        })
        .expect("custom OTP");
    let listed = call(
        &session,
        false,
        json!({
            "id":2,"method":"search","params":{"query":"GitHub"}
        }),
    );
    for row in listed["result"]["items"].as_array().expect("rows") {
        assert!(row.get("has_hotp").is_none());
        assert_eq!(row["has_totp"], false);
    }
    for id in [time, custom] {
        assert!(consume(&session, &id, |_, _| panic!("not built-in HOTP")).is_err());
    }
}
