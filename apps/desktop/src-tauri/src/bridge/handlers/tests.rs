use std::collections::BTreeMap;

mod custom_hotp;
mod diagnostics;
mod hotp;
mod locked_suggestions;
mod submitted;

use rs_pass_bridge::{Browser, PairToken, Peer, Request, SyncSummary};
use rs_pass_vault::FileSecretKeyStore;
use secrecy::SecretString;
use serde_json::{Value, json};

use rs_pass_model::ItemKind;

use super::Ctx;
use crate::commands::{items, vault};
use crate::item_view::{FieldValue, ItemInput, Kind, SecretInput};
use crate::prefs::PairedExtension;
use crate::state::Session;

const ORIGIN: &str = "chrome-extension://fcigchdmohjcocmmffjanhfknpfdfeib/";

fn peer() -> Peer {
    Peer {
        origin: ORIGIN.to_owned(),
        browser: Browser::Chrome,
    }
}

thread_local! {
    /// Token of the test's extension once a `pair` was approved; sent with every request.
    static TOKEN: std::cell::RefCell<Option<Value>> = const { std::cell::RefCell::new(None) };
}

fn approve_pairing(s: &Session, p: &Peer) -> Option<PairToken> {
    let token = PairToken::generate().ok()?;
    let entry = PairedExtension {
        origin: p.origin.clone(),
        browser: "chrome".into(),
        paired_at: 0,
        token_hash: token.hash(),
    };
    s.prefs
        .update(|prefs| prefs.extension_origins.push(entry))
        .ok()?;
    Some(token)
}

fn call(s: &Session, approve: bool, request: Value) -> Value {
    let ask = |p: &Peer, _: &str| approve.then(|| approve_pairing(s, p)).flatten();
    call_with(s, &ask, request)
}

fn call_with(s: &Session, ask: &dyn Fn(&Peer, &str) -> Option<PairToken>, request: Value) -> Value {
    call_with_changes(s, ask, request).0
}

fn call_with_changes(
    s: &Session,
    ask: &dyn Fn(&Peer, &str) -> Option<PairToken>,
    mut request: Value,
) -> (Value, bool) {
    let ctx = Ctx {
        session: s,
        ask_pairing: ask,
        focus_app: &|| {},
        reauth_needed: &|| {},
        sync_now: &|| {
            Ok(SyncSummary {
                attached: 1,
                pulled: 2,
                ..SyncSummary::default()
            })
        },
        conn: 1,
        ask_agent: &|_| crate::agents::Approval::Deny,
        wait_unlock: &|| false,
        lock_app: &|| {},
        dispatch_fill: &|_, _, _, _| false,
    };
    if request.get("token").is_none()
        && let Some(token) = TOKEN.with_borrow(Clone::clone)
    {
        request["token"] = token;
    }
    let request: Request = serde_json::from_value(request).expect("request");
    let (encoded, changed) = super::handle_with_changes(&ctx, &peer(), request);
    let bytes = encoded.expect("encode");
    let response: Value = serde_json::from_slice(&bytes).expect("json");
    if let Some(token) = response["result"].get("token") {
        TOKEN.with_borrow_mut(|t| *t = Some(token.clone()));
    }
    (response, changed)
}

/// Session on a new vault in a temp dir (kept alive by the returned guard).
fn new_vault() -> (tempfile::TempDir, Session) {
    let dir = tempfile::tempdir().expect("tempdir");
    let keys = Box::new(FileSecretKeyStore::new(dir.path().join("keys")));
    let s = Session::with_key_store(dir.path().join("vault.rspass"), keys);
    vault::create(&s, &SecretString::from("correct horse battery")).expect("vault");
    (dir, s)
}

/// `pair` request `id`, approved by the user or not.
fn pair(s: &Session, id: u64, approve: bool) -> Value {
    call(
        s,
        approve,
        json!({"id": id, "method": "pair", "params": {"code": "123456"}}),
    )
}

/// Signature counter of the first passkey of login `id`.
fn sign_count(s: &Session, id: &str) -> u32 {
    let id = id.parse().expect("uuid");
    s.with_item_vault(id, |v| {
        let ItemKind::Login(l) = v.get(id)?.kind else {
            unreachable!("login")
        };
        Ok(l.passkeys[0].sign_count)
    })
    .expect("count")
}

fn github_login(s: &Session) -> String {
    let secret = |v: &str| serde_json::from_value::<SecretInput>(json!(v)).expect("secret");
    items::create(
        s,
        &ItemInput {
            kind: Kind::Login,
            title: "GitHub".into(),
            tags: vec![],
            favorite: false,
            notes: String::new(),
            fields: BTreeMap::from([
                ("username".into(), FieldValue::Text("octo".into())),
                (
                    "urls".into(),
                    FieldValue::List(vec!["https://github.com".into()]),
                ),
            ]),
            secrets: BTreeMap::from([("password".into(), secret("s3cret"))]),
            custom: vec![],
            hide_while_locked: None,
        },
    )
    .expect("create")
}

#[test]
fn submitted_logins_are_saved_new_or_updated_never_duplicated() {
    let (_dir, s) = new_vault();
    pair(&s, 1, true);
    let id = github_login(&s);
    let page = "https://github.com/session";
    let check = |n: u64, user: &str, pass: &str| {
        let p = json!({"username": user, "password": pass, "url": page});
        call(
            &s,
            false,
            json!({"id": n, "method": "login_check", "params": p}),
        )["result"]
            .clone()
    };

    assert_eq!(check(2, "octo", "s3cret")["action"], "none");
    let changed = check(3, "Octo", "n3w-pass");
    assert_eq!(
        (changed["action"].as_str(), changed["item_id"].as_str()),
        (Some("update"), Some(id.as_str()))
    );
    let p = json!({"username": "octo", "password": "n3w-pass", "item_id": id, "vault": changed["vault_id"], "revision": changed["revision"], "url": page});
    call(
        &s,
        false,
        json!({"id": 4, "method": "login_save", "params": p}),
    );
    let fill = json!({"id": 5, "method": "fill", "params": {"id": id, "url": page}});
    assert_eq!(call(&s, false, fill)["result"]["password"], "n3w-pass");

    let other = check(6, "second", "pw-2");
    assert_eq!(other["action"], "save");
    assert_eq!(other["vaults"][0]["personal"], true);
    let p = json!({"username": "second", "password": "pw-2", "url": page});
    let saved = call(
        &s,
        false,
        json!({"id": 7, "method": "login_save", "params": p}),
    );
    let new_id = saved["result"]["id"].as_str().expect("id").to_owned();
    assert_eq!(items::get(&s, &new_id).expect("item").title, "github.com");
    assert_eq!(check(8, "second", "pw-2")["action"], "none");
}

#[test]
fn stale_login_prompts_leave_the_edited_login_untouched() {
    for (action, url, password, edit) in [
        ("update", "https://github.com", "new", "password"),
        ("update", "https://github.com", "new", "rename"),
        ("update", "https://github.com", "new", "trash"),
        ("add_site", "https://other.test", "s3cret", "password"),
        ("add_site", "https://other.test", "s3cret", "rename"),
    ] {
        let (_dir, s) = new_vault();
        pair(&s, 1, true);
        let id = github_login(&s).parse().expect("uuid");
        let mut params = json!({"username": " Octo ", "password": password, "url": url});
        let check = call(
            &s,
            false,
            json!({"id": 2, "method": "login_check", "params": params}),
        );
        assert_eq!(check["result"]["action"], action);
        params["item_id"] = check["result"]["item_id"].clone();
        params["vault"] = check["result"]["vault_id"].clone();
        params["revision"] = check["result"]["revision"].clone();
        params["add_site"] = json!(action == "add_site");

        let revisions = s
            .with_item_vault(id, |v| {
                match edit {
                    "trash" => v.trash(id)?,
                    "password" => {
                        v.set_login_password(id, "https://github.com", "octo", "changed")?;
                    }
                    _ => {
                        let mut item = v.get(id)?;
                        let ItemKind::Login(login) = &mut item.kind else {
                            panic!("login")
                        };
                        login.username = Some("other".into());
                        v.put(item)?;
                    }
                }
                Ok(v.history(id)?.len())
            })
            .expect("edit");

        let saved = call(
            &s,
            false,
            json!({"id": 3, "method": "login_save", "params": params}),
        );
        assert_eq!(saved["error"]["code"], "not_found", "{action} after {edit}");
        s.with_item_vault(id, |v| {
            let item = v.get(id)?;
            assert_eq!(item.deleted_at.is_some(), edit == "trash");
            let ItemKind::Login(login) = item.kind else {
                panic!("login")
            };
            assert_eq!(
                login.username.as_deref(),
                Some(if edit == "rename" { "other" } else { "octo" })
            );
            let expected = if edit == "password" {
                "changed"
            } else {
                "s3cret"
            };
            assert!(login.password.is_some_and(|p| p.expose() == expected));
            assert_eq!(
                login.password_history.len(),
                usize::from(edit == "password")
            );
            assert_eq!(login.urls.len(), 1);
            assert_eq!(v.history(id)?.len(), revisions);
            Ok(())
        })
        .expect("unchanged");
    }
}

#[test]
fn generate_follows_the_app_generator_defaults_and_needs_pairing() {
    use crate::commands::generator::{GeneratorDefaults, GeneratorMode};
    let dir = tempfile::tempdir().expect("tempdir");
    let keys = Box::new(FileSecretKeyStore::new(dir.path().join("keys")));
    let s = Session::with_key_store(dir.path().join("vault.rspass"), keys);
    let generate = json!({"id": 1, "method": "generate"});
    assert_eq!(
        call(&s, false, generate.clone())["error"]["code"],
        "not_paired"
    );
    call(
        &s,
        true,
        json!({"id": 2, "method": "pair", "params": {"code": "123456"}}),
    );
    let password = call(&s, false, generate.clone())["result"]["password"].clone();
    assert_eq!(password.as_str().map(str::len), Some(20));

    let mut defaults = GeneratorDefaults {
        mode: GeneratorMode::Passphrase,
        ..GeneratorDefaults::default()
    };
    defaults.passphrase.words = 4;
    defaults.passphrase.separator = "_".into();
    s.prefs.update(|p| p.generator = defaults).expect("prefs");
    let phrase = call(&s, false, generate)["result"]["password"].clone();
    assert_eq!(phrase.as_str().map(|p| p.matches('_').count()), Some(3));
}

#[test]
fn only_the_approved_installation_is_paired_not_its_origin() {
    let (_dir, s) = new_vault();
    // Pre-token entry for the same origin: ignored.
    s.prefs
        .update(|p| {
            p.extension_origins.push(PairedExtension {
                origin: ORIGIN.into(),
                browser: "chrome".into(),
                paired_at: 0,
                token_hash: String::new(),
            });
        })
        .expect("prefs");
    // Two installations with the same origin (two browsers or profiles) ask at once; the
    // user approves only the one showing 111111.
    let ask = |p: &Peer, code: &str| (code == "111111").then(|| approve_pairing(&s, p)).flatten();
    let pair = |id: u64, code: &str| {
        let r = json!({"id": id, "method": "pair", "params": {"code": code}, "token": null});
        call_with(&s, &ask, r)
    };
    let approved = pair(1, "111111");
    let token = approved["result"]["token"].clone();
    assert!(token.is_string());
    assert_eq!(pair(2, "222222")["error"]["code"], "pairing_denied");

    let status = |token: Value| {
        let r = json!({"id": 3, "method": "status", "token": token});
        call_with(&s, &ask, r)["result"]["paired"].clone()
    };
    assert_eq!(status(token.clone()), true);
    assert_eq!(status(Value::Null), false);
    assert_eq!(status(json!("forged-token")), false);
    let other = json!({"id": 4, "method": "search", "params": {"query": "x"}, "token": null});
    assert_eq!(call_with(&s, &ask, other)["error"]["code"], "not_paired");
}

#[test]
fn unpaired_extension_gets_status_only_and_secrets_need_matching_url() {
    let (_dir, s) = new_vault();
    let id = github_login(&s);
    let page = "https://gist.github.com/login";

    let status = call(&s, false, json!({"id": 1, "method": "status"}));
    assert_eq!(status["result"]["paired"], false);
    let denied = call(
        &s,
        false,
        json!({"id": 2, "method": "suggest", "params": {"url": page}}),
    );
    assert_eq!(denied["error"]["code"], "not_paired");
    let sync = || call(&s, false, json!({"id": 9, "method": "sync"}));
    assert_eq!(sync()["error"]["code"], "not_paired");
    let refused = pair(&s, 3, false);
    assert_eq!(refused["error"]["code"], "pairing_denied");
    let paired = pair(&s, 4, true);
    assert_eq!(paired["result"]["paired"], true);
    assert_eq!(sync()["result"]["pulled"], 2);

    let suggested = call(
        &s,
        false,
        json!({"id": 5, "method": "suggest", "params": {"url": page}}),
    );
    let first = &suggested["result"]["items"][0];
    assert_eq!(
        (first["id"].as_str(), first["match"].as_str()),
        (Some(id.as_str()), Some("domain"))
    );
    assert!(!suggested.to_string().contains("s3cret"));

    let other =
        json!({"id": 6, "method": "fill", "params": {"id": id, "url": "https://evil.example"}});
    assert_eq!(call(&s, false, other)["error"]["code"], "url_mismatch");
    let fill = call(
        &s,
        false,
        json!({"id": 7, "method": "fill", "params": {"id": id, "url": page}}),
    );
    assert_eq!(fill["result"]["password"], "s3cret");

    s.lock();
    let locked = call(
        &s,
        false,
        json!({"id": 8, "method": "suggest", "params": {"url": page}}),
    );
    assert_eq!(locked["result"]["unlocked"], false);
    assert_eq!(locked["result"]["items"][0]["id"], id);
    assert_eq!(locked["result"]["items"][0]["has_password"], false);
    let fill_locked = call(
        &s,
        false,
        json!({"id": 9, "method": "fill", "params": {"id": id, "url": page}}),
    );
    assert_eq!(fill_locked["error"]["code"], "locked");
}

#[test]
fn passkey_registers_lists_and_asserts_for_the_page_origin_only() {
    let (_dir, s) = new_vault();
    pair(&s, 1, true);
    let url = "http://localhost:3000/register";
    let options = json!({
        "rp": {"id": "localhost", "name": "Test"},
        "user": {"id": "dXNlcjE", "name": "alice", "displayName": "Alice"},
        "challenge": "Y2hhbGxlbmdl",
        "pubKeyCredParams": [{"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -7}],
        "authenticatorSelection": {"residentKey": "required"},
    });
    let create = |id| json!({"id": id, "method": "passkey_create", "params": {"options": options, "url": url}});
    let created = call(&s, false, create(2));
    assert_eq!(
        created["result"]["credential"]["response"]["publicKeyAlgorithm"],
        -8
    );
    let credential_id = created["result"]["credential"]["id"]
        .as_str()
        .expect("id")
        .to_owned();
    let excluded = json!({
        "id": 3, "method": "passkey_create",
        "params": {"options": {"excludeCredentials": [{"type": "public-key", "id": credential_id}], "user": options["user"], "rp": options["rp"], "challenge": "eA", "pubKeyCredParams": options["pubKeyCredParams"]}, "url": url},
    });
    assert_eq!(call(&s, false, excluded)["error"]["code"], "passkey_exists");

    let other =
        json!({"id": 4, "method": "passkey_list", "params": {"rp_id": "example.com", "url": url}});
    assert_eq!(call(&s, false, other)["error"]["code"], "url_mismatch");
    let listed = call(
        &s,
        false,
        json!({"id": 5, "method": "passkey_list", "params": {"rp_id": "localhost", "url": url}}),
    );
    assert_eq!(listed["result"]["items"][0]["user_name"], "alice");

    let request = json!({"challenge": "Y2hhbGxlbmdlMg", "rpId": "localhost"});
    let get = |id| json!({"id": id, "method": "passkey_get", "params": {"options": request, "credential_id": credential_id, "url": url}});
    let asserted = call(&s, false, get(6));
    assert_eq!(
        asserted["result"]["credential"]["id"],
        credential_id.as_str()
    );
    assert!(asserted["result"]["credential"]["response"]["signature"].is_string());
    call(&s, false, get(7));
    let id = listed["result"]["items"][0]["id"].as_str().expect("item");
    assert_eq!(sign_count(&s, id), 0, "counter not supported: stays 0");
}

#[test]
fn suggest_and_search_answer_from_the_index_with_secret_flags() {
    let (_dir, s) = new_vault();
    pair(&s, 1, true);
    let id = github_login(&s);
    let expected = json!({
        "id": id, "title": "GitHub", "username": "octo", "kind": "login",
        "has_password": true, "has_totp": false,
    });
    let suggested = call(
        &s,
        false,
        json!({"id": 2, "method": "suggest", "params": {"url": "https://github.com/login"}}),
    );
    let found = call(
        &s,
        false,
        json!({"id": 3, "method": "search", "params": {"query": "git"}}),
    );
    for answer in [suggested, found] {
        let first = &answer["result"]["items"][0];
        for (key, value) in expected.as_object().expect("object") {
            assert_eq!(&first[key], value, "{key} in {answer}");
        }
    }
}
