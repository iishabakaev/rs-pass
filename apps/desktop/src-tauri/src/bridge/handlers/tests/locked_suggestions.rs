use rs_pass_model::ItemKind;
use rs_pass_vault::FileSecretKeyStore;
use secrecy::SecretString;
use serde_json::{Value, json};

use super::{call, github_login, items, new_vault, pair, vault};
use crate::state::Session;

const PAGE: &str = "https://gist.github.com/login";
const PASSWORD: &str = "correct horse battery";

fn suggested(s: &Session, page: &str) -> Value {
    call(
        s,
        false,
        json!({"id": 2, "method": "suggest", "params": {"url": page}}),
    )
}

fn searched(s: &Session) -> Value {
    call(
        s,
        false,
        json!({"id": 3, "method": "search", "params": {"query": "GitHub", "url": PAGE}}),
    )
}

fn unlock(s: &Session) {
    vault::unlock(s, &SecretString::from(PASSWORD), None).expect("unlock");
}

fn edit_login(s: &Session, id: &str, change: impl FnOnce(&mut rs_pass_model::Login)) {
    let id = id.parse().expect("id");
    s.with_item_vault(id, |v| {
        let mut item = v.get(id)?;
        let ItemKind::Login(login) = &mut item.kind else {
            unreachable!("login")
        };
        change(login);
        Ok(v.put(item)?)
    })
    .expect("edit");
}

#[test]
fn locked_lists_obey_item_vault_and_global_opt_outs_and_latest_deletions() {
    let (_dir, s) = new_vault();
    pair(&s, 1, true);
    let shown = github_login(&s);
    let hidden = github_login(&s);
    let deleted = github_login(&s);
    s.lock();
    assert_eq!(
        suggested(&s, PAGE)["result"]["items"]
            .as_array()
            .expect("items")
            .len(),
        3
    );
    unlock(&s);
    edit_login(&s, &hidden, |l| l.hide_while_locked = true);
    s.with_item_vault(deleted.parse().expect("id"), |v| {
        Ok(v.trash(deleted.parse().expect("id"))?)
    })
    .expect("trash");
    let work = crate::commands::vaults::add(&s, "Work").expect("vault");
    s.with_account(|a| {
        let mut item = a.personal().get(shown.parse().expect("id"))?;
        let target = a.vault(work.id.parse().expect("id")).expect("work");
        item.id = rs_pass_model::ItemId::new_random();
        item.vault_id = target.id();
        target.put(item)?;
        Ok(target.set_suggest_while_locked(false)?)
    })
    .expect("work login");
    s.lock();
    for answer in [suggested(&s, PAGE), searched(&s)] {
        let rows = answer["result"]["items"].as_array().expect("items");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], shown);
        assert_eq!(rows[0]["username"], "octo");
        assert_eq!(rows[0]["has_password"], false);
        assert_eq!(rows[0]["has_totp"], false);
        assert!(!answer.to_string().contains("s3cret"));
    }
    s.prefs
        .update(|p| p.suggest_locked_off = true)
        .expect("prefs");
    assert_eq!(suggested(&s, PAGE)["result"]["items"], json!([]));
    assert_eq!(searched(&s)["result"]["items"], json!([]));
    unlock(&s);
    // Opting out keeps normal unlocked suggestions and fills available.
    assert_eq!(
        suggested(&s, PAGE)["result"]["items"]
            .as_array()
            .expect("items")
            .len(),
        3
    );
    s.lock();
    assert_eq!(suggested(&s, PAGE)["result"]["items"], json!([]));
}

#[test]
fn locked_matching_keeps_url_rules_and_https_downgrade_protection() {
    let (_dir, s) = new_vault();
    pair(&s, 1, true);
    let id = github_login(&s);
    edit_login(&s, &id, |login| {
        login.urls[0].rule = rs_pass_model::UrlRule::Host;
    });
    s.lock();
    assert_eq!(suggested(&s, PAGE)["result"]["items"], json!([]));
    assert_eq!(
        suggested(&s, "http://github.com/login")["result"]["items"],
        json!([])
    );
    assert_eq!(
        suggested(&s, "https://github.com/login")["result"]["items"][0]["id"],
        id
    );
    assert_eq!(
        suggested(&s, "https://github.com.evil.example/")["result"]["items"],
        json!([])
    );
}

#[test]
fn stale_ids_cannot_fill_copy_or_reveal_until_unlock_and_revoked_pairing_gets_nothing() {
    let (_dir, s) = new_vault();
    pair(&s, 1, true);
    let id = github_login(&s);
    s.lock();
    assert_eq!(suggested(&s, PAGE)["result"]["items"][0]["id"], id);
    for (method, params) in [
        ("fill", json!({"id": id, "url": PAGE})),
        ("fill", json!({"id": id, "url": PAGE, "add_site": true})),
        ("copy", json!({"id": id, "field": "username"})),
        ("copy", json!({"id": id, "field": "password"})),
        ("copy", json!({"id": id, "field": "totp"})),
    ] {
        assert_eq!(
            call(
                &s,
                false,
                json!({"id": 4, "method": method, "params": params})
            )["error"]["code"],
            "locked"
        );
    }
    assert_eq!(
        items::reveal(&s, &id, "password").expect_err("locked").code,
        crate::error::ErrorCode::Locked
    );
    unlock(&s);
    let fill = json!({"id": 5, "method": "fill", "params": {"id": id, "url": PAGE}});
    assert_eq!(
        call(&s, false, fill.clone())["result"]["password"],
        "s3cret"
    );
    s.prefs
        .update(|p| p.extension_origins.clear())
        .expect("revoke");
    assert_eq!(call(&s, false, fill)["error"]["code"], "not_paired");
    s.lock();
    assert_eq!(suggested(&s, PAGE)["error"]["code"], "not_paired");
    assert_eq!(searched(&s)["error"]["code"], "not_paired");
}

#[test]
fn travel_mode_invalidates_open_extension_access_and_preserves_local_logins() {
    use rs_pass_crypto::Kek;
    use rs_pass_vault::{ActivityAction, ActivitySource, travel};

    let (_dir, s) = new_vault();
    pair(&s, 1, true);
    let work = crate::commands::vaults::add(&s, "Work").expect("new vault");
    let work_id = work.id.parse().expect("vault ID");
    let id = items::create_in(
        &s,
        &crate::commands::tests::login(Some("synthetic")),
        Some(&work.id),
    )
    .expect("new login");
    let fill = json!({"id": 5, "method": "fill", "params": {"id": id, "url": PAGE}});
    assert_eq!(
        call(&s, false, fill.clone())["result"]["password"],
        "synthetic"
    );
    let kek = s
        .with_vault_id(work_id, |v| {
            let log = v.human_activity()?;
            assert_eq!(log[0].action, ActivityAction::Filled);
            assert_eq!(log[0].source, ActivitySource::Browser);
            Ok(Kek::from_bytes(&v.kek().to_bytes()))
        })
        .expect("activity");

    travel::enable(&s.data_dir, &kek, &[work_id]).expect("travel");
    assert!(s.travel_changed());
    assert_eq!(call(&s, false, fill.clone())["error"]["code"], "locked");
    s.lock();
    assert_eq!(suggested(&s, PAGE)["result"]["items"], json!([]));
    unlock(&s);
    assert_eq!(searched(&s)["result"]["items"], json!([]));
    assert_eq!(call(&s, false, fill.clone())["error"]["code"], "not_found");

    travel::disable(&s.data_dir, &kek).expect("recover");
    s.lock();
    unlock(&s);
    assert_eq!(call(&s, false, fill)["result"]["password"], "synthetic");
}

#[test]
fn process_restart_has_no_locked_access_until_unlock_and_changes_replace_old_access() {
    let (dir, s) = new_vault();
    pair(&s, 1, true);
    let id = github_login(&s);
    s.lock();
    assert_eq!(suggested(&s, PAGE)["result"]["items"][0]["id"], id);
    // Existing sealed files and pairing preferences do not supply a process suggest key.
    let restarted = Session::with_key_store(
        s.vault_path.clone(),
        Box::new(FileSecretKeyStore::new(dir.path().join("keys"))),
    );
    pair(&restarted, 1, true);
    assert_eq!(suggested(&restarted, PAGE)["result"]["items"], json!([]));
    assert_eq!(searched(&restarted)["result"]["items"], json!([]));
    unlock(&restarted);
    edit_login(&restarted, &id, |l| l.hide_while_locked = true);
    restarted.lock();
    assert_eq!(suggested(&restarted, PAGE)["result"]["items"], json!([]));
    assert_eq!(searched(&restarted)["result"]["items"], json!([]));
    vault::reset(&restarted).expect("reset");
    assert_eq!(suggested(&restarted, PAGE)["result"]["items"], json!([]));
}
