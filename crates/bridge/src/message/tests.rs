use serde_json::json;

use super::*;
use crate::RunInput;

fn request(v: &Value) -> serde_json::Result<Request> {
    serde_json::from_value(v.clone())
}

fn assert_parse(cases: impl IntoIterator<Item = (Value, Call)>) -> serde_json::Result<()> {
    for (json, call) in cases {
        assert_eq!(
            request(&json)?,
            Request {
                id: 1,
                call,
                token: None
            },
            "{json}"
        );
    }
    Ok(())
}

#[test]
fn requests_without_params_parse_from_spec_shapes() -> serde_json::Result<()> {
    assert_parse([
        (json!({"id":1,"method":"status"}), Call::Status),
        (json!({"id":1,"method":"status","params":{}}), Call::Status),
        (
            json!({"id":1,"method":"status","params":null}),
            Call::Status,
        ),
        (json!({"id":1,"method":"open_app"}), Call::OpenApp),
        (json!({"id":1,"method":"generate"}), Call::Generate(None)),
        (json!({"id":1,"method":"sync"}), Call::Sync),
    ])
}

#[test]
fn requests_with_params_parse_from_spec_shapes() -> serde_json::Result<()> {
    assert_parse([
        (
            json!({"id":1,"method":"generate","params":{"copy":true}}),
            Call::Generate(Some(GenerateParams { copy: true })),
        ),
        (
            json!({"id":1,"method":"pair","params":{"code":"123456"}}),
            Call::Pair {
                code: "123456".into(),
            },
        ),
        (
            json!({"id":1,"method":"suggest","params":{"url":"https://a.com/"}}),
            Call::Suggest {
                url: "https://a.com/".into(),
            },
        ),
        (
            json!({"id":1,"method":"search","params":{"query":"git"}}),
            Call::Search {
                query: "git".into(),
                url: None,
            },
        ),
        (
            json!({"id":1,"method":"fill","params":{"id":"i","url":"https://a.com/"}}),
            Call::Fill {
                id: "i".into(),
                url: "https://a.com/".into(),
                vault: None,
                revision: None,
                add_site: false,
            },
        ),
        (
            json!({"id":1,"method":"consume_hotp","params":{"id":"i"}}),
            Call::ConsumeHotp { id: "i".into() },
        ),
        (
            json!({"id":1,"method":"copy","params":{"id":"i","field":"totp"}}),
            Call::Copy {
                id: "i".into(),
                field: CopyField::Totp,
            },
        ),
    ])
}

#[test]
fn agent_requests_parse_from_spec_shapes() -> serde_json::Result<()> {
    assert_parse([
        (
            json!({"id":1,"method":"agent_search","params":{"query":"aws"}}),
            Call::AgentSearch {
                query: "aws".into(),
            },
        ),
        (
            json!({"id":1,"method":"agent_run","params":{
                "command":"make deploy","cwd":"/src",
                "inputs":[{"name":"AWS_SECRET","reference":"rs-pass://-/AWS/password"}]
            }}),
            Call::AgentRun {
                command: "make deploy".into(),
                cwd: "/src".into(),
                inputs: vec![RunInput {
                    name: Some("AWS_SECRET".into()),
                    reference: "rs-pass://-/AWS/password".into(),
                }],
            },
        ),
        (
            json!({"id":1,"method":"agent_create","params":{"website":"https://a.com"}}),
            Call::AgentCreate {
                title: None,
                website: Some("https://a.com".into()),
                username: None,
                vault: None,
                item_id: None,
            },
        ),
    ])
}

#[test]
fn token_travels_beside_params() -> serde_json::Result<()> {
    let json = json!({"id":2,"method":"status","token":"abc"});
    let parsed = request(&json)?;
    assert_eq!(parsed.call, Call::Status);
    assert_eq!(
        parsed.token.map(|t| t.hash()),
        Some(serde_json::from_value::<PairToken>(json!("abc"))?.hash())
    );
    Ok(())
}

#[test]
fn requests_serialize_to_spec_shapes() -> serde_json::Result<()> {
    let status = Request {
        id: 7,
        call: Call::Status,
        token: None,
    };
    assert_eq!(
        serde_json::to_value(&status)?,
        json!({"id":7,"method":"status"})
    );
    let copy = Request {
        id: 8,
        call: Call::Copy {
            id: "i".into(),
            field: CopyField::Username,
        },
        token: None,
    };
    assert_eq!(
        serde_json::to_value(&copy)?,
        json!({"id":8,"method":"copy","params":{"id":"i","field":"username"}})
    );
    Ok(())
}

#[test]
fn invalid_requests_fail_but_keep_id() {
    for bad in [
        json!({"id":3,"method":"unlock"}),
        json!({"id":3,"method":"pair"}),
        json!({"id":3,"method":"pair","params":{}}),
        json!({"id":3,"method":"status","params":{"x":1}}),
        json!({"id":3,"method":"copy","params":{"id":"i","field":"notes"}}),
        json!({"id":3,"method":"generate","params":{"length":4}}),
        json!({"method":"status"}),
    ] {
        assert!(request(&bad).is_err(), "{bad}");
    }
    assert_eq!(Request::peek_id(br#"{"id":3,"method":"unlock"}"#), Some(3));
    assert_eq!(Request::peek_id(br#"{"method":"status"}"#), None);
    assert_eq!(Request::peek_id(b"not json"), None);
}

#[test]
fn responses_match_spec_shapes() -> serde_json::Result<()> {
    let err = Response::error(4, ErrorCode::DesktopNotRunning);
    assert_eq!(
        serde_json::to_value(&err)?,
        json!({"id":4,"error":{"code":"desktop_not_running"}})
    );
    let null = Response {
        id: 5,
        outcome: Outcome::Result(Value::Null),
    };
    assert_eq!(serde_json::to_value(&null)?, json!({"id":5,"result":null}));
    let parsed: Response = serde_json::from_value(json!({"id":5,"result":null}))?;
    assert_eq!(parsed, null);
    let parsed: Response =
        serde_json::from_value(json!({"id":4,"error":{"code":"desktop_not_running"}}))?;
    assert_eq!(parsed, err);
    Ok(())
}

#[test]
fn error_codes_are_snake_case() -> serde_json::Result<()> {
    let codes = [
        (ErrorCode::NotPaired, "not_paired"),
        (ErrorCode::PairingDenied, "pairing_denied"),
        (ErrorCode::Locked, "locked"),
        (ErrorCode::NotFound, "not_found"),
        (ErrorCode::UrlMismatch, "url_mismatch"),
        (ErrorCode::InvalidRequest, "invalid_request"),
        (ErrorCode::DesktopNotRunning, "desktop_not_running"),
        (ErrorCode::Internal, "internal"),
    ];
    for (code, name) in codes {
        assert_eq!(serde_json::to_value(code)?, json!(name));
    }
    Ok(())
}

#[test]
fn status_and_pair_results_match_spec_shapes() -> crate::Result<()> {
    let status = Status {
        version: 1,
        paired: false,
        unlocked: true,
    };
    assert_eq!(
        serde_json::to_value(status)?,
        json!({"version":1,"paired":false,"unlocked":true})
    );
    assert_eq!(
        serde_json::to_value(PairResult {
            paired: true,
            token: None
        })?,
        json!({"paired":true})
    );
    Ok(())
}

#[test]
fn suggest_and_search_results_match_spec_shapes() -> crate::Result<()> {
    let suggestion = Suggestion {
        vault: None,
        revision: None,
        id: "i".into(),
        title: "GitHub".into(),
        username: Some("me".into()),
        kind: "login".into(),
        has_password: true,
        has_totp: false,
        has_hotp: false,
        custom_hotps: Vec::new(),
        matched: Some(Match::Domain),
    };
    assert_eq!(
        serde_json::to_value(SuggestResult {
            unlocked: true,
            items: vec![suggestion.clone()]
        })?,
        json!({"unlocked":true,"items":[{"id":"i","title":"GitHub","username":"me","kind":"login",
            "has_password":true,"has_totp":false,"match":"domain"}]})
    );
    let unmatched = Suggestion {
        matched: None,
        username: None,
        ..suggestion
    };
    let value = serde_json::to_value(SearchResult {
        items: vec![unmatched],
    })?;
    assert_eq!(value["items"][0]["match"], Value::Null);
    assert_eq!(value["items"][0]["username"], Value::Null);
    Ok(())
}

#[test]
fn events_and_encoded_results_match_spec_shapes() -> crate::Result<()> {
    assert_eq!(
        serde_json::to_value(Event {
            event: EventKind::Locked
        })?,
        json!({"event":"locked"})
    );
    let creds = Credentials {
        username: None,
        password: Some(Zeroizing::new("pw".into())),
        totp: None,
    };
    let frame = Response::encode_result(9, &creds)?;
    let value: Value = serde_json::from_slice(&frame)?;
    assert_eq!(
        value,
        json!({"id":9,"result":{"username":null,"password":"pw","totp":null}})
    );
    assert_eq!(
        Response::encode_result(2, &())?.as_slice(),
        br#"{"id":2,"result":null}"#
    );
    Ok(())
}

#[test]
fn generated_debug_hides_the_password() {
    let generated = Generated {
        password: Zeroizing::new("hunter2".into()),
    };
    assert!(!format!("{generated:?}").contains("hunter2"));
}

#[test]
fn credentials_debug_hides_values() {
    let creds = Credentials {
        username: Some("alice".into()),
        password: Some(Zeroizing::new("hunter2".into())),
        totp: None,
    };
    let debug = format!("{creds:?}");
    assert!(
        !debug.contains("alice") && !debug.contains("hunter2"),
        "{debug}"
    );
}

#[test]
fn hotp_capability_is_optional_for_older_peers_and_only_serialized_when_true() -> crate::Result<()>
{
    let old = json!({"id":"i", "title":"GitHub", "username":null, "kind":"login",
        "has_password":false, "has_totp":false, "match":null});
    let mut suggestion: Suggestion = serde_json::from_value(old.clone())?;
    assert!(!suggestion.has_hotp);
    assert_eq!(serde_json::to_value(&suggestion)?, old);
    suggestion.has_hotp = true;
    assert_eq!(serde_json::to_value(&suggestion)?["has_hotp"], true);
    assert_eq!(
        Call::ConsumeHotp { id: "i".into() }.method(),
        "consume_hotp"
    );
    assert_eq!(
        serde_json::to_value(Call::ConsumeHotp { id: "i".into() })?,
        json!({"method":"consume_hotp", "params":{"id":"i"}})
    );
    Ok(())
}

#[test]
fn custom_hotp_requests_require_one_explicit_source_without_builtin_fallback() -> crate::Result<()>
{
    for source in [
        json!({"id":"00000000-0000-0000-0000-000000000001"}),
        json!({"label":" Counter "}),
    ] {
        let value =
            json!({"id":1,"method":"consume_custom_hotp","params":{"id":"i","source":source}});
        let request: Request = serde_json::from_value(value.clone())?;
        assert_eq!(request.call.method(), "consume_custom_hotp");
        assert_eq!(serde_json::to_value(request)?, value);
    }
    for source in [
        json!(null),
        json!({}),
        json!({"id":"i","label":"Counter"}),
        json!({"counter":"0"}),
    ] {
        assert!(
            request(
                &json!({"id":1,"method":"consume_custom_hotp","params":{"id":"i","source":source}})
            )
            .is_err()
        );
    }
    assert!(request(&json!({"id":1,"method":"consume_custom_hotp","params":{"id":"i"}})).is_err());
    Ok(())
}
