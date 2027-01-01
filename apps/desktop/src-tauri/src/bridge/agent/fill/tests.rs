mod frame;
mod safari;

use std::cell::Cell;

use rs_pass_bridge::{Call, PairToken, Request, SyncSummary};
use serde_json::{Value, json};

use super::*;
use crate::agents::{Approval, log};
use crate::bridge::agent::tests::{PASSWORD, allow_personal, aws_login, unlocked};
use crate::bridge::handlers::handle;
use crate::prefs::PairedExtension;

const URL: &str = "https://aws.amazon.com/login";

fn ctx<'a>(s: &'a Session, conn: u64, ask: &'a dyn Fn(&AgentAsk) -> Approval) -> Ctx<'a> {
    Ctx {
        session: s,
        conn,
        ask_agent: ask,
        ask_pairing: &|_, _| None,
        focus_app: &|| {},
        reauth_needed: &|| {},
        sync_now: &|| Ok(SyncSummary::default()),
        wait_unlock: &|| false,
        lock_app: &|| {},
        dispatch_fill: &|_, _, _, _| false,
    }
}

fn paired(s: &Session) -> (Peer, PairToken) {
    let token = PairToken::generate().expect("token");
    let peer = Peer {
        origin: "chrome-extension://fcigchdmohjcocmmffjanhfknpfdfeib/".into(),
        browser: Browser::Chrome,
    };
    s.prefs
        .update(|p| {
            p.extension_origins.push(PairedExtension {
                origin: peer.origin.clone(),
                browser: "chrome".into(),
                paired_at: 0,
                token_hash: token.hash(),
            });
        })
        .expect("pair");
    (peer, token)
}

fn pending(s: &Session, item: &str) -> (String, std::sync::mpsc::Receiver<BrowserFillStatus>) {
    pending_frame(s, item, None)
}

fn pending_frame(
    s: &Session,
    item: &str,
    frame: Option<BrowserFrame>,
) -> (String, std::sync::mpsc::Receiver<BrowserFillStatus>) {
    s.browser_fills.connect(1);
    s.browser_fills.connect(2);
    let prefs = s.prefs.get().ai_agents;
    let item = item.parse().expect("id");
    let generation = s.generation();
    let (vault, line) = target(s, &prefs, item, URL, generation).expect("target");
    s.browser_fills
        .insert(FillRequest {
            owner: 1,
            generation,
            browser: Browser::Chrome,
            item,
            vault,
            url: URL.into(),
            frame,
            agent: "test-agent".into(),
            line,
        })
        .expect("pending")
}

fn wire(ctx: &Ctx<'_>, peer: &Peer, token: Option<PairToken>, call: Call) -> Value {
    serde_json::from_slice(&handle(ctx, peer, Request { id: 1, call, token }).expect("reply"))
        .expect("json")
}

#[test]
fn full_roundtrip_approves_once_reveals_only_to_paired_extension_and_returns_status() {
    let (_dir, s) = unlocked();
    allow_personal(&s);
    let item = aws_login(&s);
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
                frame: None,
            }
        );
        assert!(a.items.iter().any(|i| i.contains("AWS")));
        Approval::Once
    };
    let dispatch = |browser, ticket: &str, url: &str, frame: Option<&BrowserFrame>| {
        assert_eq!(browser, Browser::Chrome);
        let browser_ctx = ctx(&s, 2, &ask);
        let result = wire(
            &browser_ctx,
            &peer,
            Some(token.clone()),
            Call::BrowserFillClaim {
                ticket: ticket.into(),
                url: url.into(),
                frame: frame.cloned(),
            },
        );
        assert_eq!(result["result"]["password"], PASSWORD);
        assert!(result["result"]["totp"].is_string());
        assert!(
            wire(
                &browser_ctx,
                &peer,
                Some(token.clone()),
                Call::BrowserFillClaim {
                    ticket: ticket.into(),
                    url: url.into(),
                    frame: frame.cloned(),
                }
            )["error"]
                .is_object()
        );
        let done = wire(
            &browser_ctx,
            &peer,
            Some(token.clone()),
            Call::BrowserFillDone {
                ticket: ticket.into(),
                status: BrowserFillStatus::Filled,
            },
        );
        assert!(done["error"].is_null());
        true
    };
    let mut agent_ctx = ctx(&s, 1, &|_| Approval::Deny);
    agent_ctx.dispatch_fill = &dispatch;
    let result = wire(
        &agent_ctx,
        &Peer {
            origin: "model".into(),
            browser: Browser::Agent,
        },
        None,
        Call::AgentFill {
            item_id: item,
            url: URL.into(),
            browser: Browser::Chrome,
        },
    );
    assert_eq!(result, json!({"id":1,"result":{"status":"filled"}}));
    assert_eq!(asked.get(), 1);
    let entries = log::read(&s.data_dir);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].tool, "fill");
    assert!(entries[0].allowed);
}

#[test]
fn pairing_and_peer_isolation_precede_claim_and_denial_logs_without_values() {
    let (_dir, s) = unlocked();
    allow_personal(&s);
    let item = aws_login(&s);
    let (peer, token) = paired(&s);
    let (ticket, _rx) = pending(&s, &item);
    let asked = Cell::new(0);
    let ask = |_: &AgentAsk| {
        asked.set(asked.get() + 1);
        Approval::Deny
    };
    let context = ctx(&s, 2, &ask);
    let call = || Call::BrowserFillClaim {
        ticket: ticket.clone(),
        url: URL.into(),
        frame: None,
    };
    assert_eq!(
        wire(&context, &peer, None, call())["error"]["code"],
        "not_paired"
    );
    let agent = Peer {
        origin: "model".into(),
        browser: Browser::Agent,
    };
    assert_eq!(
        wire(&context, &agent, None, call())["error"]["code"],
        "invalid_request"
    );
    assert_eq!(asked.get(), 0);
    let denied = wire(&context, &peer, Some(token), call());
    assert_eq!(denied["error"]["code"], "denied");
    assert!(!denied.to_string().contains(PASSWORD));
    assert_eq!(asked.get(), 1);
    assert!(!log::read(&s.data_dir)[0].allowed);
}

#[test]
fn lock_preferences_pairing_and_expiry_are_rechecked_after_native_approval() {
    for change in ["generation", "off", "vault", "pairing", "cancel"] {
        let (_dir, s) = unlocked();
        allow_personal(&s);
        let item = aws_login(&s);
        let (peer, token) = paired(&s);
        let (ticket, _rx) = pending(&s, &item);
        let ask = |_: &AgentAsk| {
            match change {
                "generation" => {
                    s.lock();
                }
                "off" => s
                    .prefs
                    .update(|p| p.ai_agents.enabled = false)
                    .expect("prefs"),
                "vault" => s
                    .prefs
                    .update(|p| p.ai_agents.vaults.clear())
                    .expect("prefs"),
                "pairing" => s
                    .prefs
                    .update(|p| p.extension_origins.clear())
                    .expect("prefs"),
                _ => {
                    s.browser_fills.finish(&ticket);
                }
            }
            Approval::Once
        };
        let result = claim(&ctx(&s, 2, &ask), &peer, &token, &ticket, URL, None, None);
        assert!(result.is_err(), "{change} must refuse credentials");
        assert!(
            log::read(&s.data_dir).is_empty(),
            "no successful secret read"
        );
    }
}

#[test]
fn unsupported_unsafe_or_nonmatching_urls_never_dispatch_or_prompt() {
    let (_dir, s) = unlocked();
    allow_personal(&s);
    let item = aws_login(&s);
    let context = ctx(&s, 1, &|_| panic!("no dialog"));
    let prefs = s.prefs.get().ai_agents;
    for url in [
        "https://other.test/",
        "https://user@aws.amazon.com/",
        "file:///tmp/x",
        "https://aws.amazon.com/\n",
        "https://aws.amazon.com/\u{202e}x",
        "HTTPS://aws.amazon.com/",
    ] {
        assert!(request(&context, &prefs, "model", &item, url, Browser::Chrome, None).is_err());
    }
    s.prefs
        .update(|p| p.ai_agents.vaults.clear())
        .expect("prefs");
    assert!(
        request(
            &context,
            &s.prefs.get().ai_agents,
            "model",
            &item,
            URL,
            Browser::Chrome,
            None,
        )
        .is_err()
    );
}

#[test]
fn browser_fill_counts_toward_the_same_secret_access_limits() {
    let (_dir, s) = unlocked();
    allow_personal(&s);
    let item = aws_login(&s);
    let (peer, token) = paired(&s);
    let (ticket, _rx) = pending(&s, &item);
    let item_id = item.parse().expect("id");
    for _ in 0..rs_pass_vault::guard::MAX_ACCESSES {
        s.guard.check(item_id, std::time::Instant::now());
    }
    let reauth = Cell::new(false);
    let notify = || reauth.set(true);
    let mut context = ctx(&s, 2, &|_| Approval::Once);
    context.reauth_needed = &notify;
    assert_eq!(
        claim(&context, &peer, &token, &ticket, URL, None, None).expect_err("access limit"),
        ErrorCode::ReauthRequired
    );
    assert!(reauth.get());
    assert_eq!(log::read(&s.data_dir), []);
}
