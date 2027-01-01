use super::*;

fn safari_pair(s: &Session) -> (Peer, PairToken, PairToken) {
    let peer = Peer {
        browser: Browser::Safari,
        origin: "safari-web-extension://dev.rs-pass/".into(),
    };
    let token = PairToken::generate().expect("token");
    let second_token = PairToken::generate().expect("second token");
    s.prefs
        .update(|p| {
            for token in [&token, &second_token] {
                p.extension_origins.push(PairedExtension {
                    origin: peer.origin.clone(),
                    browser: "safari".into(),
                    paired_at: 0,
                    token_hash: token.hash(),
                });
            }
        })
        .expect("pair");
    (peer, token, second_token)
}

#[test]
fn safari_poll_claim_and_ack_use_distinct_connections_and_keep_exact_frame() {
    let (_dir, s) = unlocked();
    allow_personal(&s);
    let item = aws_login(&s).parse().expect("login id");
    let prefs = s.prefs.get().ai_agents;
    let generation = s.generation();
    let (vault, line) = target(&s, &prefs, item, URL, generation).expect("target");
    let (peer, token, second_token) = safari_pair(&s);
    let frame = BrowserFrame {
        id: 6,
        url: "https://aws.amazon.com/embedded".into(),
    };
    s.browser_fills.connect(1);
    let (ticket, result) = s
        .browser_fills
        .insert(FillRequest {
            owner: 1,
            generation,
            browser: Browser::Safari,
            item,
            vault,
            url: URL.into(),
            frame: Some(frame.clone()),
            agent: "test-agent".into(),
            line,
        })
        .expect("admit");
    let approved = Cell::new(0);
    let ask = |prompt: &AgentAsk| {
        assert_eq!(prompt.remember, None);
        assert_eq!(
            prompt.action,
            AskAction::Fill {
                browser: "safari".into(),
                url: URL.into(),
                frame: Some(frame.clone()),
            }
        );
        approved.set(approved.get() + 1);
        Approval::Once
    };
    let one_shot = |conn, token, call| {
        s.browser_fills.connect(conn);
        let reply = wire(&ctx(&s, conn, &ask), &peer, token, call);
        s.browser_fills.disconnect(conn);
        reply
    };
    let poll = |url: &str| Call::SafariFillPoll { url: url.into() };
    assert_eq!(one_shot(2, None, poll(URL))["error"]["code"], "not_paired");
    assert_eq!(
        one_shot(
            3,
            Some(token.clone()),
            poll("https://aws.amazon.com/elsewhere")
        )["result"],
        json!([])
    );
    let pending = one_shot(4, Some(token.clone()), poll(URL));
    assert_eq!(pending["result"][0]["ticket"], ticket);
    assert_eq!(pending["result"][0]["frame"]["id"], frame.id);
    assert!(!pending.to_string().contains(PASSWORD));
    assert!(!pending.to_string().contains(&item.to_string()));

    let attempt = ItemId::new_random().to_string();
    let claim = |frame| Call::SafariFillClaim {
        ticket: ticket.clone(),
        url: URL.into(),
        frame,
        attempt: attempt.clone(),
    };
    assert!(one_shot(5, Some(token.clone()), claim(None))["error"].is_object());
    assert_eq!(
        one_shot(6, Some(token.clone()), claim(Some(frame.clone())))["result"]["password"],
        PASSWORD
    );
    assert!(one_shot(7, Some(token.clone()), claim(Some(frame.clone())))["error"].is_object());
    assert_eq!(approved.get(), 1);
    let done = |attempt| Call::SafariFillDone {
        ticket: ticket.clone(),
        attempt,
        status: BrowserFillStatus::Filled,
    };
    assert!(one_shot(8, Some(second_token), done(attempt.clone()))["error"].is_object());
    assert!(
        one_shot(
            9,
            Some(token.clone()),
            done(ItemId::new_random().to_string())
        )["error"]
            .is_object()
    );
    assert!(one_shot(10, Some(token), done(attempt))["error"].is_null());
    assert_eq!(
        result.try_recv().expect("status"),
        BrowserFillStatus::Filled
    );
}
