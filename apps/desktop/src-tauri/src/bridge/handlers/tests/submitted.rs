use rs_pass_model::{ItemId, ItemKind, UrlRule, VaultId};
use rs_pass_vault::{Scope, Vault, vault_path_in};
use serde_json::{Value, json};

use super::{call, github_login, new_vault, pair};
use crate::commands::{sharing, sync, vaults};
use crate::error::CommandResult;
use crate::state::Session;

fn submit(s: &Session, method: &str, params: &Value) -> Value {
    call(
        s,
        false,
        json!({"id": 9, "method": method, "params": params}),
    )
}

#[test]
fn stale_update_and_repeated_save_recheck_the_other_session() -> CommandResult<()> {
    for concurrent in ["B", "C", "note"] {
        let (_dir, s) = new_vault();
        pair(&s, 1, true);
        let id = github_login(&s).parse().expect("item");
        let mut other = s.with_vault(|v| Ok(Vault::unlock_with_key(&s.vault_path, v.kek())?))?;
        let mut params = json!({"url":"https://github.com", "username":"octo", "password":"B"});
        let checked = submit(&s, "login_check", &params);
        let review = &checked["result"];
        assert_eq!(review["action"], "update");
        params["item_id"] = review["item_id"].clone();
        params["vault"] = review["vault_id"].clone();
        params["revision"] = review["revision"].clone();
        if concurrent == "note" {
            other.edit_current(id, |item, _, _| {
                item.notes = Some(rs_pass_model::SecretText::from("note".to_owned()));
                Ok(Some(()))
            })?;
        } else {
            other.set_login_password(id, "https://github.com", "octo", concurrent)?;
        }
        let before = other.current_revision(id)?.hlc;
        let (saved, changed) = super::call_with_changes(
            &s,
            &|_, _| None,
            json!({"id":9,"method":"login_save","params":params}),
        );
        assert_eq!(changed, concurrent == "note");
        if concurrent == "C" {
            assert_eq!(saved["error"]["code"], "not_found");
            assert_eq!(other.current_revision(id)?.hlc, before);
            let next = submit(&s, "login_check", &params);
            params["revision"] = next["result"]["revision"].clone();
            assert_eq!(
                submit(&s, "login_save", &params)["result"]["id"],
                id.to_string()
            );
        } else {
            assert_eq!(saved["result"]["id"], id.to_string());
            if concurrent == "B" {
                assert_eq!(other.current_revision(id)?.hlc, before);
            }
        }
        let item = other.get(id)?;
        assert_eq!(item.notes.is_some(), concurrent == "note");
        let ItemKind::Login(login) = item.kind else {
            panic!("login")
        };
        assert_eq!(
            login.password_history.len(),
            if concurrent == "C" { 2 } else { 1 }
        );
        assert!(login.password.is_some_and(|p| p.expose() == "B"));
    }
    Ok(())
}

#[test]
fn two_saves_create_one_login_and_save_new_uses_the_selected_vault() -> CommandResult<()> {
    let (_dir, s) = new_vault();
    pair(&s, 1, true);
    let work = vaults::add(&s, "Work")?.id;
    let mut params = json!({"url":"https://one.test", "username":"ann", "password":"B"});
    for _ in 0..2 {
        assert_eq!(
            submit(&s, "login_check", &params)["result"]["action"],
            "save"
        );
    }
    let save = || {
        super::call_with_changes(
            &s,
            &|_, _| None,
            json!({"id":9,"method":"login_save","params":params}),
        )
    };
    let (created, first) = save();
    let id = created["result"]["id"].clone();
    assert!(id.is_string() && first);
    let (stored, again) = save();
    assert_eq!(stored["result"]["id"], id);
    assert!(!again);
    params["url"] = json!("https://two.test");
    let prompt = submit(&s, "login_check", &params);
    assert_eq!(prompt["result"]["action"], "add_site");
    params["vault"] = json!(work);
    assert_eq!(
        submit(&s, "login_save", &params)["error"]["code"],
        "not_found"
    );
    params["save_new"] = json!(true);
    let new = submit(&s, "login_save", &params)["result"]["id"].clone();
    assert!(new.is_string() && new != id);
    s.with_account(|a| {
        assert_eq!(a.anchor().items(Scope::Active)?.len(), 1);
        let v = a.vault(work.parse().expect("id")).expect("Work");
        assert_eq!(v.items(Scope::Active)?[0].id.to_string(), new);
        Ok(())
    })
}

#[test]
fn joined_editor_inherits_host_for_save_and_add_even_after_reopen() -> CommandResult<()> {
    let (_owner_dir, owner) = new_vault();
    let (_dir, s) = new_vault();
    pair(&s, 1, true);
    let shared = tempfile::tempdir().expect("shared");
    let work: VaultId = vaults::add(&owner, "Work")?.id.parse().expect("id");
    let key = s.with_vault(|v| {
        v.set_default_url_rule(UrlRule::Host)?;
        Ok(v.member_key())
    })?;
    owner.with_vault_id(work, |v| {
        v.sync_attach(shared.path())?;
        v.share(key, rs_pass_vault::Role::Editor)?;
        Ok(())
    })?;
    sync::sync_once(&owner, work)?;
    let folder = shared.path().join(work.to_string());
    sharing::join(&s, work, |account, kek, path| {
        account.join_shared(kek, &folder, path)
    })?;
    let mut params = json!({"url":"https://one.test", "username":"ann", "password":"B","vault":work.to_string()});
    let saved = submit(&s, "login_save", &params);
    let id = saved["result"]["id"]
        .as_str()
        .expect("id")
        .parse()
        .expect("item");
    params["url"] = json!("https://two.test/login");
    let check = submit(&s, "login_check", &params);
    assert_eq!(check["result"]["action"], "add_site");
    params["item_id"] = check["result"]["item_id"].clone();
    params["revision"] = check["result"]["revision"].clone();
    params["add_site"] = json!(true);
    assert_eq!(
        submit(&s, "login_save", &params)["result"]["id"],
        saved["result"]["id"]
    );
    let reopened = s.with_vault(|v| {
        Ok(Vault::unlock_with_key(
            &vault_path_in(&s.data_dir, work),
            v.kek(),
        )?)
    })?;
    let ItemKind::Login(l) = reopened.get(id)?.kind else {
        panic!("login")
    };
    assert_eq!(l.urls.len(), 2);
    assert!(l.urls.iter().all(|u| u.rule == UrlRule::Host));
    assert_eq!(reopened.rank("https://sub.two.test").len(), 0);
    assert_eq!(reopened.rank("https://sub.one.test").len(), 0);
    Ok(())
}

#[test]
fn archive_is_readable_but_save_and_update_target_only_the_replacement() -> CommandResult<()> {
    let (_dir, s) = new_vault();
    pair(&s, 1, true);
    let work: VaultId = vaults::add(&s, "Work")?.id.parse().expect("id");
    let mut params = json!({"url":"https://shop.test/login","username":"ann","password":"one","vault":work.to_string()});
    let saved = submit(&s, "login_save", &params);
    let id: ItemId = saved["result"]["id"]
        .as_str()
        .expect("item")
        .parse()
        .expect("id");
    let new = s.with_account(|a| {
        let (kek, old) = a.with_kek(work).expect("work");
        let next = old.recreate(kek, &s.data_dir)?.vault;
        let new = next.id();
        a.add(next);
        Ok(new)
    })?;
    params["password"] = json!("two");
    let checked = submit(&s, "login_check", &params);
    assert_eq!(checked["result"]["vault_id"], new.to_string());
    params["vault"] = json!(new.to_string());
    params["item_id"] = checked["result"]["item_id"].clone();
    params["revision"] = checked["result"]["revision"].clone();
    assert_eq!(
        submit(&s, "login_save", &params)["result"]["id"],
        id.to_string()
    );
    s.with_vault_id(work, |v| {
        let ItemKind::Login(old) = v.get(id)?.kind else {
            panic!("login")
        };
        assert!(old.password.is_some_and(|p| p.expose() == "one"));
        Ok(())
    })?;
    params["username"] = json!("other");
    let checked = submit(&s, "login_check", &params);
    let targets = checked["result"]["vaults"].as_array().expect("choices");
    assert_eq!(targets.len(), 2);
    assert_eq!(targets[0]["personal"], true);
    assert_eq!(targets[1]["id"], new.to_string());
    Ok(())
}

#[test]
fn passkey_selection_rechecks_the_user_before_saving() -> CommandResult<()> {
    let (_dir, s) = new_vault();
    pair(&s, 1, true);
    let id: ItemId = github_login(&s).parse().expect("id");
    let mut other = s.with_vault(|v| Ok(Vault::unlock_with_key(&s.vault_path, v.kek())?))?;
    let params = json!({"url":"https://github.com/register","item_id":id.to_string(),"options":{
        "rp":{"id":"github.com","name":"Example"},"user":{"id":"dXNlcjE","name":"octo","displayName":"Example"},
        "challenge":"Y2hhbGxlbmdl","pubKeyCredParams":[{"type":"public-key","alg":-7}]}});
    let edit = |v: &mut Vault, user: &str| {
        v.edit_current(id, |item, _, _| {
            let ItemKind::Login(login) = &mut item.kind else {
                panic!("login")
            };
            login.username = Some(user.to_owned());
            item.notes = Some(rs_pass_model::SecretText::from("edited".to_owned()));
            Ok(Some(()))
        })
    };
    edit(&mut other, "other")?;
    let before = other.current_revision(id)?.hlc;
    assert_eq!(
        submit(&s, "passkey_create", &params)["error"]["code"],
        "not_found"
    );
    assert_eq!(other.current_revision(id)?.hlc, before);
    edit(&mut other, "octo")?;
    assert!(submit(&s, "passkey_create", &params)["result"]["credential"].is_object());
    let saved = other.get(id)?;
    assert!(saved.notes.is_some_and(|n| n.expose() == "edited"));
    let ItemKind::Login(l) = saved.kind else {
        panic!("login")
    };
    assert_eq!(l.passkeys.len(), 1);
    Ok(())
}

#[test]
fn travel_never_promotes_a_visible_shared_vault_to_personal() -> CommandResult<()> {
    for count in 0..=2 {
        let (_dir, s) = new_vault();
        pair(&s, 1, true);
        let work: VaultId = vaults::add(&s, "Work")?.id.parse().expect("id");
        let family: VaultId = vaults::add(&s, "Family")?.id.parse().expect("id");
        s.with_vault(|v| {
            let ids = [v.id(), family, work];
            Ok(rs_pass_vault::travel::enable(
                &s.data_dir,
                v.kek(),
                &ids[..3 - count],
            )?)
        })?;
        s.lock();
        crate::commands::vault::unlock(
            &s,
            &secrecy::SecretString::from("correct horse battery"),
            None,
        )?;
        let mut params = json!({"url":"https://shop.test/login","username":"ann","password":"one"});
        let checked = submit(&s, "login_check", &params);
        let choices = checked["result"]["vaults"].as_array().expect("vaults");
        assert_eq!(choices.len(), count);
        assert!(choices.iter().all(|v| v["personal"] == false));
        assert_eq!(
            checked["result"]["action"],
            if count == 0 { "none" } else { "save" }
        );
        assert_eq!(
            submit(&s, "login_save", &params)["error"]["code"],
            "not_found"
        );
        if count > 0 {
            params["vault"] = json!(work.to_string());
            assert!(submit(&s, "login_save", &params)["result"]["id"].is_string());
            s.with_vault_id(work, |v| {
                let file = Vault::unlock_with_key(&vault_path_in(&s.data_dir, work), v.kek())?;
                assert_eq!(file.items(Scope::Active)?.len(), 1);
                Ok(())
            })?;
        }
    }
    Ok(())
}

#[test]
fn unsuitable_rule_rejects_both_browser_writes_without_a_revision() -> CommandResult<()> {
    let (_dir, s) = new_vault();
    pair(&s, 1, true);
    let id = github_login(&s);
    let (vault, revision) = s.with_vault(|v| {
        v.set_default_url_rule(UrlRule::Regex)?;
        let current = v.current_revision(id.parse().expect("item"))?;
        Ok((v.id().to_string(), Vault::login_revision(&current)))
    })?;
    let url = "https://shop.test/login";
    let add = json!({"url":url, "id":id, "vault":vault,"revision":revision,"add_site":true});
    let save = json!({"url":url, "username":"ann","password":"one","vault":vault});
    for (method, params) in [("fill", add), ("login_save", save)] {
        assert_eq!(submit(&s, method, &params)["error"]["code"], "url_mismatch");
        s.with_vault(|v| {
            assert_eq!(v.items(Scope::Active)?.len(), 1);
            let current = v.current_revision(id.parse().expect("id"))?;
            assert_eq!(Vault::login_revision(&current), revision);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn failed_fill_does_not_add_a_site() -> CommandResult<()> {
    let (_dir, s) = new_vault();
    pair(&s, 1, true);
    let id: ItemId = github_login(&s).parse().expect("item");
    let (vault, revision) = s.with_vault(|v| {
        v.edit_current(id, |item, _, _| {
            let ItemKind::Login(login) = &mut item.kind else {
                panic!("login")
            };
            login.totp = Some(rs_pass_model::SecretText::from(
                "invalid-test-uri".to_owned(),
            ));
            Ok(Some(()))
        })?;
        Ok((
            v.id().to_string(),
            Vault::login_revision(&v.current_revision(id)?),
        ))
    })?;
    let params = json!({"url":"https://shop.test/login","id":id.to_string(),"vault":vault,"revision":revision,"add_site":true});
    assert_eq!(submit(&s, "fill", &params)["error"]["code"], "internal");
    s.with_vault(|v| {
        assert_eq!(Vault::login_revision(&v.current_revision(id)?), revision);
        Ok(())
    })
}
