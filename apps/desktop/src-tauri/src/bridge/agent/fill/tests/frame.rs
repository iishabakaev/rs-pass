use super::*;

fn embedded() -> BrowserFrame {
    BrowserFrame {
        id: 7,
        url: "https://aws.amazon.com/embedded?signin=1#form".into(),
    }
}

#[test]
fn iframe_roundtrip_binds_both_full_urls_and_id_and_shows_them_before_revealing() {
    let (_dir, s) = unlocked();
    allow_personal(&s);
    let item = aws_login(&s);
    let frame = embedded();
    let (peer, token) = paired(&s);
    s.browser_fills.connect(1);
    s.browser_fills.connect(2);
    let asked = Cell::new(0);
    let ask = |a: &AgentAsk| {
        asked.set(asked.get() + 1);
        assert_eq!(a.remember, None);
        assert_eq!(
            a.action,
            AskAction::Fill {
                browser: "chrome".into(),
                url: URL.into(),
                frame: Some(frame.clone()),
            }
        );
        let message = crate::agents::dialog::message(a);
        assert!(message.contains(URL));
        assert!(message.contains(&frame.url));
        assert!(message.contains('7'));
        Approval::Once
    };
    let dispatch = |browser, ticket: &str, url: &str, target: Option<&BrowserFrame>| {
        assert_eq!(browser, Browser::Chrome);
        assert_eq!(url, URL);
        assert_eq!(target, Some(&frame));
        let context = ctx(&s, 2, &ask);
        // A stale/old extension cannot turn an iframe request into a top-level fill.
        assert_eq!(
            wire(
                &context,
                &peer,
                Some(token.clone()),
                Call::BrowserFillClaim {
                    ticket: ticket.into(),
                    url: url.into(),
                    frame: None,
                }
            )["error"]["code"],
            "denied"
        );
        let credentials = wire(
            &context,
            &peer,
            Some(token.clone()),
            Call::BrowserFillClaim {
                ticket: ticket.into(),
                url: url.into(),
                frame: target.cloned(),
            },
        );
        assert_eq!(credentials["result"]["password"], PASSWORD);
        assert!(
            wire(
                &context,
                &peer,
                Some(token.clone()),
                Call::BrowserFillDone {
                    ticket: ticket.into(),
                    status: BrowserFillStatus::Filled,
                }
            )["error"]
                .is_null()
        );
        true
    };
    let mut context = ctx(&s, 1, &|_| Approval::Deny);
    context.dispatch_fill = &dispatch;
    let result = wire(
        &context,
        &Peer {
            origin: "model".into(),
            browser: Browser::Agent,
        },
        None,
        Call::AgentFillFrame {
            item_id: item,
            url: URL.into(),
            browser: Browser::Chrome,
            frame: frame.clone(),
        },
    );
    assert_eq!(result, json!({"id":1,"result":{"status":"filled"}}));
    assert_eq!(asked.get(), 1);
    let log = log::read(&s.data_dir);
    assert_eq!(log.len(), 1);
    assert!(log[0].allowed);
    let saved = serde_json::to_string(&log).expect("log");
    assert!(!saved.contains(URL));
    assert!(!saved.contains(&frame.url));
    assert!(!saved.contains(PASSWORD));
}

#[test]
fn iframe_request_refuses_unsafe_ids_urls_and_either_unmatched_destination() {
    let (_dir, s) = unlocked();
    allow_personal(&s);
    let item = aws_login(&s);
    let context = ctx(&s, 1, &|_| panic!("must not ask"));
    let prefs = s.prefs.get().ai_agents;
    for frame in [
        BrowserFrame {
            id: 0,
            ..embedded()
        },
        BrowserFrame {
            id: u32::MAX,
            ..embedded()
        },
        BrowserFrame {
            url: "https://other.test/".into(),
            ..embedded()
        },
        BrowserFrame {
            url: "http://aws.amazon.com/".into(),
            ..embedded()
        },
        BrowserFrame {
            url: "https://user:password@aws.amazon.com/".into(),
            ..embedded()
        },
        BrowserFrame {
            url: "https://aws.amazon.com/\u{202e}form".into(),
            ..embedded()
        },
        BrowserFrame {
            url: "https://aws.amazon.com/\n".into(),
            ..embedded()
        },
        BrowserFrame {
            url: format!("https://aws.amazon.com/{}", "x".repeat(2048)),
            ..embedded()
        },
    ] {
        assert!(
            request(
                &context,
                &prefs,
                "model",
                &item,
                URL,
                Browser::Chrome,
                Some(&frame)
            )
            .is_err()
        );
    }
    assert_eq!(
        request(
            &context,
            &prefs,
            "model",
            &item,
            "https://phishing.test/",
            Browser::Chrome,
            Some(&embedded())
        )
        .expect_err("top URL mismatch"),
        ErrorCode::UrlMismatch
    );
}

#[test]
fn latest_signed_login_rules_must_still_match_both_urls_after_approval() {
    use rs_pass_model::ItemKind;
    let frame_url = embedded().url;
    for retained in [URL, frame_url.as_str()] {
        let (_dir, s) = unlocked();
        allow_personal(&s);
        let item = aws_login(&s);
        let (peer, token) = paired(&s);
        let frame = embedded();
        let (ticket, _rx) = pending_frame(&s, &item, Some(frame.clone()));
        let ask = |_: &AgentAsk| {
            s.with_vault(|v| {
                let mut current = v.get(item.parse().expect("id"))?;
                let ItemKind::Login(login) = &mut current.kind else {
                    panic!("login")
                };
                login.urls = vec![rs_pass_model::UrlMatch {
                    url: retained.into(),
                    rule: rs_pass_model::UrlRule::Exact,
                }];
                v.put(current)?;
                Ok(())
            })
            .expect("change while approving");
            Approval::Once
        };
        let result = claim(
            &ctx(&s, 2, &ask),
            &peer,
            &token,
            &ticket,
            URL,
            Some(&frame),
            None,
        );
        assert_eq!(
            result.expect_err("one URL no longer matches"),
            ErrorCode::UrlMismatch
        );
        assert_eq!(log::read(&s.data_dir), []);
    }
}
