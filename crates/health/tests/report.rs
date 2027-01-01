//! Offline report over a small synthetic vault.

use rs_pass_health::{Options, Result, analyze};
use rs_pass_model::{
    Item, ItemId, ItemKind, Login, PasswordHistoryEntry, SecretText, Timestamp, UrlMatch, UrlRule,
    VaultId,
};

const DAY: i64 = 86_400_000;
const NOW: Timestamp = Timestamp(1_000 * DAY);
const STRONG: &str = "correct-horse-battery-staple-91!";

fn login(url: &str, password: &str) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id: VaultId::from_bytes([1; 16]),
        title: "item".into(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(NOW.0 - DAY),
        modified: NOW,
        kind: ItemKind::Login(Login {
            urls: vec![UrlMatch {
                url: url.into(),
                rule: UrlRule::Domain,
            }],
            username: Some("alice".into()),
            password: Some(SecretText::from(password.to_owned())),
            ..Login::default()
        }),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
    }
}

fn with_totp(mut item: Item) -> Item {
    if let ItemKind::Login(l) = &mut item.kind {
        l.totp = Some(SecretText::from(
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP".to_owned(),
        ));
    }
    item
}

#[test]
fn finds_weak_reused_old_and_missing_2fa() -> Result<()> {
    let weak = login("https://unknown.invalid", "password1");
    let reused_a = with_totp(login("https://a.invalid", STRONG));
    let reused_b = with_totp(login("https://b.invalid", STRONG));
    let mut old = with_totp(login("https://c.invalid", "another-long-unique-pass-82?"));
    old.created = Timestamp(NOW.0 - 900 * DAY);
    let mut changed = with_totp(login("https://d.invalid", "yet-another-unique-secret-73#"));
    changed.created = Timestamp(NOW.0 - 900 * DAY);
    if let ItemKind::Login(l) = &mut changed.kind {
        l.password_history.push(PasswordHistoryEntry {
            password: SecretText::from("prior".to_owned()),
            replaced: Timestamp(NOW.0 - 10 * DAY),
        });
    }
    let no_2fa = login("https://gist.github.com/x", "github-strong-unique-pass-55$");
    let has_2fa = with_totp(login("https://github.com", "second-github-unique-pass-66%"));
    let mut trashed = login("https://unknown.invalid", "password1");
    trashed.deleted_at = Some(NOW);

    let items = [
        weak.clone(),
        reused_a.clone(),
        reused_b.clone(),
        old.clone(),
        changed,
        no_2fa.clone(),
        has_2fa,
        trashed,
    ];
    let report = analyze(&items, &Options::new(NOW))?;

    assert_eq!(
        report.weak.iter().map(|w| w.item).collect::<Vec<_>>(),
        [weak.id]
    );
    assert_eq!(report.reused.len(), 1);
    let mut group = report.reused.first().cloned().unwrap_or_default();
    group.sort();
    let mut expected = vec![reused_a.id, reused_b.id];
    expected.sort();
    assert_eq!(group, expected);
    assert_eq!(
        report
            .old
            .iter()
            .map(|o| (o.item, o.age_days))
            .collect::<Vec<_>>(),
        [(old.id, 900)]
    );
    assert_eq!(report.missing_2fa, [no_2fa.id]);
    Ok(())
}

fn card(expiry: &str) -> Item {
    let mut item = login("https://bank.test", STRONG);
    item.kind = ItemKind::Card(rs_pass_model::Card {
        expiry: Some(expiry.into()),
        ..rs_pass_model::Card::default()
    });
    item
}

fn dismiss(item: &mut Item, finding: rs_pass_model::Finding, at: Timestamp) {
    let d = rs_pass_model::Dismissal { finding, at };
    match &mut item.kind {
        ItemKind::Login(l) => l.dismissed.push(d),
        ItemKind::Card(c) => c.dismissed.push(d),
        _ => {}
    }
}

#[test]
fn plain_http_logins_are_reported() -> Result<()> {
    let insecure = login("http://intranet.test/login", STRONG);
    let mut never = login("https://ok.test", STRONG);
    if let ItemKind::Login(l) = &mut never.kind {
        l.urls.push(UrlMatch {
            url: "http://old.test".into(),
            rule: UrlRule::Never,
        });
    }
    let items = [insecure.clone(), login("https://safe.test", STRONG), never];
    assert_eq!(
        analyze(&items, &Options::new(NOW))?.insecure_urls,
        [insecure.id]
    );
    Ok(())
}

#[test]
fn expired_and_expiring_cards() -> Result<()> {
    let now = Timestamp(1_790_467_200_000); // 2026-09-27
    let expired = card("08/2026");
    let this_month = card("09/26");
    let soon = card("2026-10");
    let later = card("12/2027");
    let unreadable = card("soon");
    let items = [
        expired.clone(),
        this_month.clone(),
        soon.clone(),
        later,
        unreadable,
    ];
    let report = analyze(&items, &Options::new(now))?;
    assert_eq!(report.expired_cards, [expired.id]);
    assert_eq!(report.expiring_cards, [this_month.id, soon.id]);
    Ok(())
}

#[test]
fn dismissed_findings_stay_hidden_until_the_password_changes() -> Result<()> {
    use rs_pass_model::Finding;
    let mut weak = login("https://a.test", "123456");
    dismiss(&mut weak, Finding::Weak, NOW);
    let mut http = login("http://b.test", STRONG);
    dismiss(&mut http, Finding::InsecureUrl, NOW);
    let mut card = card("08/1972");
    dismiss(&mut card, Finding::CardExpired, NOW);
    let items = [weak.clone(), http, card];
    let report = analyze(&items, &Options::new(NOW))?;
    assert!(report.weak.is_empty() && report.insecure_urls.is_empty());
    assert_eq!(report.expired_cards.len(), 0);

    // A password set after the dismissal is a new finding.
    if let ItemKind::Login(l) = &mut weak.kind {
        l.password_history.push(PasswordHistoryEntry {
            password: SecretText::from("old".to_owned()),
            replaced: Timestamp(NOW.0 + 1),
        });
    }
    let report = analyze(&[weak.clone()], &Options::new(Timestamp(NOW.0 + 2)))?;
    assert_eq!(report.weak.len(), 1);
    Ok(())
}

#[test]
fn upgrade_suggestions_match_sites_and_separate_passkeys_per_vault_and_account() -> Result<()> {
    use rs_pass_model::{Passkey, SecretBytes};
    let mut account_key = login("", "");
    let rp = Passkey {
        rp_id: "github.com".into(),
        user_handle: vec![1],
        user_name: " Alice ".into(),
        user_display_name: None,
        credential_id: vec![2],
        private_key: SecretBytes::from(vec![3]),
        sign_count: 0,
        created: NOW,
        discoverable: true,
    };
    let ItemKind::Login(key_login) = &mut account_key.kind else {
        unreachable!()
    };
    key_login.passkeys.push(rp.clone());
    let same_account = login("https://github.com/login", STRONG);
    let mut another_account = same_account.clone();
    another_account.id = ItemId::new_random();
    let ItemKind::Login(other) = &mut another_account.kind else {
        unreachable!()
    };
    other.username = Some("bob".into());
    let mut another_vault = login("github.com", STRONG);
    another_vault.vault_id = VaultId::from_bytes([2; 16]);
    let mut same_login = login("https://github.com", STRONG);
    let ItemKind::Login(own) = &mut same_login.kind else {
        unreachable!()
    };
    own.username = None;
    own.passkeys.push(rp);
    let mut hidden = login("https://accounts.google.com", STRONG);
    let ItemKind::Login(l) = &mut hidden.kind else {
        unreachable!()
    };
    l.hide_passkey_upgrade = true;
    let mut regex = login("https://github.com", STRONG);
    let ItemKind::Login(l) = &mut regex.kind else {
        unreachable!()
    };
    l.urls[0].rule = UrlRule::Regex;
    let mut items = vec![
        same_account,
        another_account.clone(),
        another_vault.clone(),
        same_login,
        account_key,
        hidden.clone(),
        regex,
    ];
    for url in [
        "https://github.com.example.invalid",
        "http://accounts.google.com",
        "https://someone@accounts.google.com",
        "https://accounts.google.com:9000",
        "https://my-team.github.com",
        "androidapp://github.com",
    ] {
        items.push(login(url, STRONG));
    }
    let report = analyze(&items, &Options::new(NOW))?;
    assert_eq!(
        report.passkey_upgrades,
        [another_account.id, another_vault.id]
    );
    assert_eq!(report.dismissed_passkey_upgrades, [hidden.id]);
    Ok(())
}
