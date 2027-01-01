use super::{
    Approval, Cell, PASSWORD, Value, agent, allow_personal, aws_login, call_as, json, personal,
    unlocked,
};

#[test]
fn remembered_command_approval_binds_arguments_folder_and_every_input_destination() {
    let (_dir, s) = unlocked();
    allow_personal(&s);
    let id = aws_login(&s);
    let asked = Cell::new(0);
    let long = Approval::For(std::time::Duration::from_mins(15));
    let invoke = |approval, params: Value| {
        call_as(
            &s,
            &agent(),
            approval,
            &asked,
            json!({"id": 1, "method": "agent_run", "params": params}),
        )
    };
    let mut params = json!({"command": "deploy 'two args'", "cwd": "/tmp/project", "inputs": [
        {"name": "USER", "reference": "rs-pass://-/AWS/username"},
        {"name": "TOKEN", "reference": "rs-pass://-/AWS/password"}
    ]});
    assert_eq!(
        invoke(long, params.clone())["result"]["values"],
        json!(["deploy", PASSWORD])
    );

    let reference = |field: &str| format!("rs-pass://{}/{id}/{field}", personal(&s));
    params["inputs"] = json!([
        {"name": "TOKEN", "reference": reference("PASSWORD")},
        {"name": "USER", "reference": reference("USERNAME")}
    ]);
    assert_eq!(
        invoke(Approval::Deny, params.clone())["result"]["values"],
        json!([PASSWORD, "deploy"])
    );
    assert_eq!(
        asked.get(),
        1,
        "resolved references and input order retain the approval"
    );

    let other = aws_login(&s);
    let mut variants = Vec::new();
    for (path, value) in [
        ("command", json!("other-program 'two args'")),
        ("command", json!("deploy two args")),
        ("cwd", json!("/tmp/other")),
    ] {
        let mut changed = params.clone();
        changed[path] = value;
        variants.push(changed);
    }
    for name in [json!("OTHER_TOKEN"), Value::Null] {
        let mut changed = params.clone();
        changed["inputs"][0]["name"] = name;
        variants.push(changed);
    }
    let mut added = params.clone();
    added["inputs"]
        .as_array_mut()
        .expect("inputs")
        .push(json!({"name": "NOTES", "reference": reference("notes")}));
    variants.push(added);
    let mut removed = params.clone();
    removed["inputs"].as_array_mut().expect("inputs").pop();
    variants.push(removed);
    let mut swapped = params.clone();
    swapped["inputs"][0]["reference"] = json!(reference("username"));
    swapped["inputs"][1]["reference"] = json!(reference("password"));
    variants.push(swapped);
    let mut other_item = params.clone();
    other_item["inputs"][0]["reference"] = json!(format!("rs-pass://-/{other}/password"));
    variants.push(other_item);
    for (n, changed) in variants.into_iter().enumerate() {
        let result = invoke(Approval::Deny, changed);
        assert_eq!(result["error"]["code"], "denied", "change {n}");
        assert!(
            result.get("result").is_none(),
            "denied change {n} leaked values"
        );
        assert_eq!(asked.get(), u32::try_from(n).expect("small count") + 2);
    }
}

#[test]
fn remembered_command_compares_text_beyond_the_dialog_truncation() {
    let (_dir, s) = unlocked();
    allow_personal(&s);
    aws_login(&s);
    let asked = Cell::new(0);
    let invoke = |approval, params: Value| {
        call_as(
            &s,
            &agent(),
            approval,
            &asked,
            json!({"id": 1, "method": "agent_run", "params": params}),
        )
    };
    let params = json!({
        "command": format!("deploy {} approved", "x".repeat(650)),
        "cwd": format!("/tmp/{}approved", "x".repeat(350)),
        "inputs": [{"name": "TOKEN", "reference": "rs-pass://-/AWS/password"}]
    });
    let long = Approval::For(std::time::Duration::from_mins(15));
    assert_eq!(
        invoke(long, params.clone())["result"]["values"],
        json!([PASSWORD])
    );
    for path in ["command", "cwd"] {
        let mut changed = params.clone();
        changed[path] = json!(format!("{}different", params[path].as_str().expect("text")));
        let result = invoke(Approval::Deny, changed);
        assert_eq!(result["error"]["code"], "denied", "full {path} must match");
        assert!(result.get("result").is_none());
    }
    assert_eq!(asked.get(), 3);
}

#[test]
fn remembered_custom_field_approval_never_uses_builtin_or_unicode_normalization() {
    let (_dir, s) = unlocked();
    allow_personal(&s);
    let input: super::ItemInput = serde_json::from_value(json!({
        "kind": "login", "title": "Collision", "tags": [], "favorite": false,
        "notes": "", "fields": {}, "secrets": {}, "custom": [
            {"label": "API-key", "kind": "hidden", "section": null, "value": "hyphen-secret"},
            {"label": "API_key", "kind": "hidden", "section": null, "value": "underscore-secret"},
            {"label": "Ä", "kind": "hidden", "section": null, "value": "upper-secret"},
            {"label": "ä", "kind": "hidden", "section": null, "value": "lower-secret"}
        ]
    }))
    .expect("input");
    let id = super::items::create(&s, &input).expect("create");
    let asked = Cell::new(0);
    let long = Approval::For(std::time::Duration::from_mins(15));
    for (first, different, value) in [
        ("API-key", "API_key", "hyphen-secret"),
        ("%C3%84", "%C3%A4", "upper-secret"),
    ] {
        let reference = |field| format!("rs-pass://-/{id}/{field}");
        let approved = super::run(&s, long, &asked, &[&reference(first)]);
        assert_eq!(approved["result"]["values"], json!([value]));
        let denied = super::run(&s, Approval::Deny, &asked, &[&reference(different)]);
        assert_eq!(
            denied["error"]["code"], "denied",
            "different custom label {different}"
        );
        assert!(
            denied.get("result").is_none(),
            "another custom field leaked"
        );
        let again = super::run(&s, Approval::Deny, &asked, &[&reference(first)]);
        assert_eq!(again["result"]["values"], json!([value]));
    }
    assert_eq!(
        asked.get(),
        4,
        "each different resolved field needs its own approval"
    );
}

#[test]
fn locking_and_unlocking_during_approval_never_releases_values_or_a_current_grant() {
    let (_dir, s) = unlocked();
    allow_personal(&s);
    aws_login(&s);
    let asked = Cell::new(0);
    let ask = |_: &super::AgentAsk| {
        asked.set(asked.get() + 1);
        assert!(s.lock());
        super::vault::unlock(
            &s,
            &secrecy::SecretString::from("correct horse battery"),
            None,
        )
        .expect("unlock during dialog");
        Approval::For(std::time::Duration::from_mins(15))
    };
    let ctx = super::Ctx {
        session: &s,
        ask_pairing: &|_: &super::Peer, _: &str| -> Option<super::PairToken> { None },
        focus_app: &|| {},
        reauth_needed: &|| {},
        sync_now: &|| Ok(super::SyncSummary::default()),
        conn: 1,
        ask_agent: &ask,
        wait_unlock: &|| false,
        lock_app: &|| {},
        dispatch_fill: &|_, _, _, _| false,
    };
    let request = json!({"id": 1, "method": "agent_run", "params": {
        "command": "env", "cwd": "/tmp", "inputs": [
            {"name": "V0", "reference": "rs-pass://-/AWS/password"}
        ]
    }});
    let parsed: super::Request = serde_json::from_value(request.clone()).expect("request");
    let bytes = super::handle(&ctx, &agent(), parsed).expect("encode");
    let interrupted: Value = serde_json::from_slice(&bytes).expect("reply");
    assert_eq!(interrupted["error"]["code"], "locked");
    assert!(interrupted.get("result").is_none());
    let next = call_as(&s, &agent(), Approval::Deny, &asked, request);
    assert_eq!(next["error"]["code"], "denied");
    assert!(next.get("result").is_none());
    assert_eq!(
        asked.get(),
        2,
        "stale approval covers no request after unlock"
    );
}
