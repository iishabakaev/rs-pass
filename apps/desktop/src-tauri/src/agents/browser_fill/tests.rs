use super::*;

fn request(owner: u64) -> FillRequest {
    FillRequest {
        owner,
        generation: 7,
        browser: Browser::Chrome,
        item: ItemId::new_random(),
        vault: VaultId::new_random(),
        url: "https://bank.test/login".into(),
        frame: None,
        agent: "test".into(),
        line: "Bank".into(),
    }
}

#[test]
fn only_one_matching_live_browser_claims_and_acknowledges_once() {
    let fills = PendingFills::default();
    for conn in 1..=3 {
        fills.connect(conn);
    }
    let request = request(1);
    let (ticket, receiver) = fills.insert(request.clone()).expect("insert");
    assert!(
        fills
            .claim(&ticket, 2, Browser::Firefox, &request.url, None)
            .is_err()
    );
    assert!(
        fills
            .claim(&ticket, 2, Browser::Chrome, "https://other.test/", None)
            .is_err()
    );
    assert!(
        fills
            .complete(&ticket, 2, BrowserFillStatus::Filled)
            .is_err()
    );
    fills
        .claim(&ticket, 2, Browser::Chrome, &request.url, None)
        .expect("claim");
    assert!(
        fills
            .claim(&ticket, 3, Browser::Chrome, &request.url, None)
            .is_err()
    );
    assert!(
        fills
            .complete(&ticket, 3, BrowserFillStatus::Filled)
            .is_err()
    );
    fills
        .complete(&ticket, 2, BrowserFillStatus::Filled)
        .expect("complete");
    assert_eq!(
        receiver.try_recv().expect("result"),
        BrowserFillStatus::Filled
    );
    assert!(!fills.valid(&ticket, &Claimant::Port(2)));
    assert!(
        fills
            .complete(&ticket, 2, BrowserFillStatus::Filled)
            .is_err()
    );
}

#[test]
fn eof_cancels_pending_and_claimed_work_and_refuses_late_worker_insertion() {
    let fills = PendingFills::default();
    fills.connect(1);
    fills.connect(2);
    let first = request(1);
    let (ticket, receiver) = fills.insert(first.clone()).expect("insert");
    fills.disconnect(1);
    assert_eq!(
        receiver.try_recv().expect("cancel"),
        BrowserFillStatus::NotFilled
    );
    assert!(
        fills.insert(first.clone()).is_err(),
        "request thread started after owner EOF"
    );
    assert!(
        fills
            .claim(&ticket, 2, Browser::Chrome, &first.url, None)
            .is_err()
    );
    fills.connect(1);
    let (ticket, receiver) = fills.insert(first.clone()).expect("insert");
    fills
        .claim(&ticket, 2, Browser::Chrome, &first.url, None)
        .expect("claim");
    fills.disconnect(2);
    assert_eq!(
        receiver.try_recv().expect("cancel"),
        BrowserFillStatus::Unknown
    );
    assert!(!fills.valid(&ticket, &Claimant::Port(2)));
    let (ticket, _receiver) = fills.insert(first.clone()).expect("insert");
    assert!(
        fills
            .claim(&ticket, 2, Browser::Chrome, &first.url, None)
            .is_err(),
        "late extension worker"
    );
}

#[test]
fn expiry_and_admission_budgets_never_reuse_or_overwrite_a_request() {
    let fills = PendingFills::default();
    fills.connect(90);
    let mut tickets = Vec::new();
    for owner in 1..=MAX_PENDING as u64 {
        fills.connect(owner);
        let r = request(owner);
        let (ticket, receiver) = fills.insert(r.clone()).expect("within budget");
        assert!(fills.insert(r).is_err(), "one per MCP connection");
        tickets.push((ticket, receiver));
    }
    fills.connect(99);
    assert!(fills.insert(request(99)).is_err(), "total budget");
    let (claimed, _) = tickets.first().expect("ticket");
    fills
        .claim(
            claimed,
            90,
            Browser::Chrome,
            "https://bank.test/login",
            None,
        )
        .expect("claim");
    for entry in fills.pending.lock().expect("pending").values_mut() {
        entry.expires = Instant::now();
    }
    assert!(!fills.valid(claimed, &Claimant::Port(90)));
    fills
        .insert(request(99))
        .expect("expired entries reclaimed");
    for (i, (ticket, receiver)) in tickets.into_iter().enumerate() {
        assert_eq!(
            receiver.try_recv().expect("expired"),
            if i == 0 {
                BrowserFillStatus::Unknown
            } else {
                BrowserFillStatus::NotFilled
            }
        );
        assert!(
            fills
                .claim(
                    &ticket,
                    90,
                    Browser::Chrome,
                    "https://bank.test/login",
                    None
                )
                .is_err()
        );
    }
}

#[test]
fn iframe_claim_must_match_full_top_url_frame_id_and_full_frame_url_without_consuming_on_mismatch()
{
    let fills = PendingFills::default();
    fills.connect(1);
    fills.connect(2);
    let frame = BrowserFrame {
        id: 42,
        url: "https://bank.test/embedded?login=1#form".into(),
    };
    let mut request = request(1);
    request.frame = Some(frame.clone());
    let (ticket, _receiver) = fills.insert(request.clone()).expect("pending");
    for wrong in [
        None,
        Some(BrowserFrame {
            id: 43,
            ..frame.clone()
        }),
        Some(BrowserFrame {
            url: "https://bank.test/embedded?login=2#form".into(),
            ..frame.clone()
        }),
    ] {
        assert!(
            fills
                .claim(&ticket, 2, Browser::Chrome, &request.url, wrong.as_ref())
                .is_err()
        );
    }
    assert!(
        fills
            .claim(
                &ticket,
                2,
                Browser::Chrome,
                "https://bank.test/other",
                Some(&frame)
            )
            .is_err()
    );
    assert_eq!(
        fills
            .claim(&ticket, 2, Browser::Chrome, &request.url, Some(&frame))
            .expect("exact claim")
            .frame,
        Some(frame)
    );
}
