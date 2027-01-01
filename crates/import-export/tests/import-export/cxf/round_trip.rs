//! Round trip of every mapped item type; what export cannot hold.

use base64ct::{Base64, Encoder, LineEnding};
use rs_pass_import_export::{Format, WarningKind, export_cxf, export_passkeys};
use rs_pass_model::{
    Address, AgeKey, ApiCredential, Card, CustomKind, Identity, Item, ItemKind, Login, Note,
    SshKey, Timestamp, Totp, UrlMatch, UrlRule,
};
use serde_json::{Value, json};
use ssh_key::PrivateKey;

use super::{
    TOTP_URI, TestResult, assert_signs, base, ed25519_key, field, find, fixture_key, new_passkey,
    public_of, run, s,
};

#[test]
fn credential_exchange_copies_only_active_passkeys_and_they_still_sign() -> TestResult {
    let now = Timestamp(1_700_000_000_000);
    let [mut active, mut trashed] = logins()?;
    trashed.deleted_at = Some(now);
    let ItemKind::Login(login) = &mut active.kind else {
        return Err("expected a login".into());
    };
    let original = &login.passkeys[0];
    let credential_id = original.credential_id.clone();
    let public = public_of(original.private_key.expose())?;
    let mut unsupported = new_passkey(now)?;
    unsupported.sign_count = 1;
    login.passkeys.push(unsupported);
    let note = base(
        "Unrelated",
        ItemKind::Note(Note {
            body: s("unrelated secret"),
        }),
    );

    let (exported, count) = export_passkeys(&[active, trashed, note], now)?;
    assert_eq!(count, 1);
    assert!(matches!(
        &exported.warnings[0].kind,
        WarningKind::PasskeyCounterNotExported { .. }
    ));
    let mut items = run(&exported.bytes)?.items;
    assert_eq!(items.len(), 1);
    let item = &mut items[0];
    assert_eq!(item.title, "Mail");
    assert!(item.notes.is_none() && item.custom.is_empty());
    let ItemKind::Login(login) = &mut item.kind else {
        return Err("expected an imported login".into());
    };
    assert_eq!(login.username.as_deref(), Some("alice"));
    assert!(login.password.is_none() && login.totp.is_none());
    assert_eq!(login.passkeys.len(), 1);
    assert_eq!(login.passkeys[0].credential_id, credential_id);
    assert_signs(&mut login.passkeys[0], "https://login.example.com", &public)
}

fn logins() -> Result<[Item; 2], Box<dyn std::error::Error>> {
    let created = Timestamp(1_700_000_000_000);
    let mut login = base(
        "Mail",
        ItemKind::Login(Login {
            urls: vec![UrlMatch {
                url: "https://mail.example.com".into(),
                rule: UrlRule::Domain,
            }],
            username: Some("alice".into()),
            password: Some(s("p@ss word")),
            totp: Some(s(TOTP_URI)),
            password_history: Vec::new(),
            passkeys: vec![new_passkey(created)?],
            ..Login::default()
        }),
    );
    login.notes = Some(s("recovery codes in safe"));
    login.tags = vec!["work".into(), "mail".into()];
    login.favorite = true;
    login.custom = vec![
        field("Plain", CustomKind::Text, "text", None),
        field("PIN", CustomKind::Hidden, "1234", Some("More")),
        field("Backup", CustomKind::Email, "b@example.com", Some("More")),
        field("Since", CustomKind::Date, "2020-02-29", None),
    ];
    let passkey_only = base(
        "example.com",
        ItemKind::Login(Login {
            passkeys: vec![new_passkey(created)?],
            ..Login::default()
        }),
    );
    Ok([login, passkey_only])
}

fn all_kinds() -> Result<Vec<Item>, Box<dyn std::error::Error>> {
    let [login, passkey_only] = logins()?;
    let mut note = base(
        "Diary",
        ItemKind::Note(Note {
            body: s("# Day 1\nall good"),
        }),
    );
    note.notes = Some(s("second note"));
    let card = base(
        "Visa",
        ItemKind::Card(Card {
            holder: Some("Alice Doe".into()),
            number: Some(s("4111 1111 1111 1111")),
            brand: Some("Visa".into()),
            expiry: Some("08/2027".into()),
            cvv: Some(s("123")),
            pin: Some(s("0000")),
            billing_address: None,
            dismissed: Vec::new(),
        }),
    );
    let identity = base(
        "Me",
        ItemKind::Identity(Box::new(Identity {
            title: Some("Dr.".into()),
            first_name: Some("Alice".into()),
            middle_name: Some("B.".into()),
            last_name: Some("Doe".into()),
            email: Some("alice@example.com".into()),
            phone: Some("+1 555 0100".into()),
            company: Some("ACME".into()),
            birth_date: Some("1990-05-15".into()),
            address: Some(Address {
                street: Some("1 Main St".into()),
                city: Some("Springfield".into()),
                region: Some("CA".into()),
                postal_code: Some("12345".into()),
                country: Some("US".into()),
            }),
        })),
    );
    let totp = base(
        "ACME 2FA",
        ItemKind::Totp(Totp {
            uri: s(TOTP_URI),
            issuer: Some("ACME".into()),
            account: Some("alice".into()),
        }),
    );
    let ssh = base("laptop", ItemKind::SshKey(ed25519_key("alice@laptop")?));
    let api = base(
        "Service",
        ItemKind::ApiCredential(ApiCredential {
            key: Some(s("fixture-key")),
            secret: Some(s("fixture-secret")),
            host: Some("https://api.example".into()),
            expires: Some("2030-01-02".into()),
        }),
    );
    let wifi = base(
        "Home",
        ItemKind::Wifi(rs_pass_model::Wifi {
            ssid: Some(" Home ".into()),
            security: Some("wpa2-personal".into()),
            password: Some(s("fixture-wifi")),
            hidden: Some(true),
        }),
    );
    let mut items = vec![
        login,
        passkey_only,
        note,
        card,
        identity,
        totp,
        ssh,
        api,
        wifi,
    ];
    for (kind, issued) in [
        ("passport", "2012-10-15"),
        ("driver_license", "2018-03-20"),
        ("residence permit", "summer 2015"),
    ] {
        items.push(base(
            kind,
            ItemKind::IdDocument(rs_pass_model::IdDocument {
                kind: Some(kind.into()),
                number: Some(s("TEST-12345")),
                issuer: Some("Registry".into()),
                issued: Some(issued.into()),
                expires: Some("2030-06-01".into()),
            }),
        ));
    }
    Ok(items)
}

/// Copies the fields import regenerates (ids) and compares the CBOR encoding.
fn assert_same(original: &[Item], imported: &mut [Item]) -> TestResult {
    assert_eq!(original.len(), imported.len());
    for (a, b) in original.iter().zip(imported.iter_mut()) {
        b.id = a.id;
        for (fa, fb) in a.custom.iter().zip(&mut b.custom) {
            fb.id = fa.id;
        }
        assert_eq!(
            minicbor::to_vec(&*b)?,
            minicbor::to_vec(a)?,
            "item {:?}",
            a.title
        );
    }
    Ok(())
}

#[test]
fn round_trip_keeps_every_mapped_type() -> TestResult {
    let items = all_kinds()?;
    let exported = export_cxf(&items, Timestamp(1_800_000_000_000))?;
    assert!(exported.warnings.is_empty(), "{:?}", exported.warnings);
    assert!(!format!("{exported:?}").contains("p@ss word"));
    assert_eq!(
        rs_pass_import_export::detect(None, &exported.bytes),
        Some(Format::Cxf)
    );
    let mut imported = run(&exported.bytes)?;
    assert!(imported.warnings.is_empty(), "{:?}", imported.warnings);
    assert_same(&items, &mut imported.items)?;

    let ItemKind::Login(original) = &items[0].kind else {
        return Err("not a login".into());
    };
    let ItemKind::Login(back) = &mut imported.items[0].kind else {
        return Err("not a login".into());
    };
    let public = public_of(original.passkeys[0].private_key.expose())?;
    assert_signs(&mut back.passkeys[0], "https://login.example.com", &public)
}

#[test]
fn ecdsa_ssh_key_round_trips() -> TestResult {
    let cxf = json!({
        "version": {"major": 1, "minor": 0},
        "exporterRpId": "x.example", "exporterDisplayName": "X", "timestamp": 0,
        "accounts": [{"id": "AA", "username": "", "email": "", "collections": [], "items": [{
            "id": "AQ", "title": "server", "creationAt": 1, "modifiedAt": 2,
            "credentials": [{"type": "ssh-key", "keyType": "ecdsa-sha2-nistp256",
                "privateKey": fixture_key("key")?, "keyComment": "ops"}],
        }]}],
    });
    let first = run(cxf.to_string().as_bytes())?;
    assert!(first.warnings.is_empty(), "{:?}", first.warnings);
    let ItemKind::SshKey(key) = &first.items[0].kind else {
        return Err("not an SSH key".into());
    };
    assert_eq!(key.algorithm, "ecdsa-sha2-nistp256");
    assert!(key.public_key.ends_with(" ops"));
    let mut again = run(&export_cxf(&first.items, Timestamp(0))?.bytes)?;
    assert_same(&first.items, &mut again.items)
}

fn encrypted_ssh_key(rounds: u32) -> Result<SshKey, Box<dyn std::error::Error>> {
    let mut key = ed25519_key("ops")?;
    let plain = PrivateKey::from_openssh(key.private_key.expose())?;
    let kdf = ssh_key::Kdf::Bcrypt {
        salt: vec![7; 16],
        rounds: 16,
    };
    let mut bytes = plain
        .encrypt_with(ssh_key::Cipher::Aes256Ctr, kdf, 1, "pw")?
        .to_bytes()?
        .to_vec();
    let mut needle = vec![7; 16];
    needle.extend(16u32.to_be_bytes());
    let at = bytes
        .windows(needle.len())
        .position(|w| w == needle.as_slice())
        .ok_or("rounds field")?
        + 16;
    bytes
        .get_mut(at..at + 4)
        .ok_or("rounds field")?
        .copy_from_slice(&rounds.to_be_bytes());
    // Encode the wire bytes directly so parser rejection is observable in the test.
    let mut buffer = vec![0; bytes.len() * 2];
    let mut encoder = Encoder::<Base64>::new_wrapped(&mut buffer, 70, LineEnding::LF)?;
    encoder.encode(&bytes)?;
    let body = encoder.finish()?;
    key.private_key =
        format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n")
            .into();
    key.passphrase = Some(s("pw"));
    Ok(key)
}

fn assert_ssh_key_skipped(key: SshKey, reason: &'static str) -> TestResult {
    let exported = export_cxf(&[base("slow", ItemKind::SshKey(key))], Timestamp(0))?;
    assert_eq!(exported.warnings.len(), 1);
    let warning = &exported.warnings[0];
    assert_eq!(warning.item, "slow");
    assert_eq!(warning.kind, WarningKind::SshKeyNotExported { reason });
    assert_eq!(
        warning.kind.to_string(),
        format!("SSH key not exported: {reason}")
    );
    let payload: Value = serde_json::from_slice(&exported.bytes)?;
    assert!(
        payload["accounts"][0]["items"]
            .as_array()
            .is_some_and(Vec::is_empty)
    );
    Ok(())
}

#[test]
fn cxf_skips_ssh_key_with_non_utf8_comment_without_truncating_it() -> TestResult {
    let mut key = ed25519_key("ops")?;
    let mut private = PrivateKey::from_openssh(key.private_key.expose())?;
    private.set_comment(b"ops\xffprod".as_slice());
    key.private_key = s(&private.to_openssh(LineEnding::LF)?);
    assert_ssh_key_skipped(key, "unreadable OpenSSH key")
}

#[test]
fn encrypted_ssh_key_rounds_limit_is_checked_before_the_passphrase() -> TestResult {
    let mut at_limit = encrypted_ssh_key(1024)?;
    at_limit.passphrase = None;
    assert_ssh_key_skipped(at_limit, "encrypted key without passphrase")?;

    let over = encrypted_ssh_key(1025)?;
    let parsed = PrivateKey::from_openssh(over.private_key.expose())?;
    assert!(matches!(
        parsed.kdf(),
        ssh_key::Kdf::Bcrypt { rounds: 1025, .. }
    ));
    assert_ssh_key_skipped(over, "key derivation rounds above the export limit")
}

#[test]
fn encrypted_ssh_key_with_huge_kdf_rounds_is_not_exported() -> TestResult {
    let key = encrypted_ssh_key(u32::MAX)?;
    assert!(matches!(
        PrivateKey::from_openssh(key.private_key.expose()),
        Err(ssh_key::Error::Crypto)
    ));
    assert_ssh_key_skipped(key, "unreadable OpenSSH key")
}

#[test]
fn export_warns_about_what_cxf_cannot_hold() -> TestResult {
    let mut items = all_kinds()?;
    if let ItemKind::Login(l) = &mut items[0].kind {
        l.passkeys[0].sign_count = 3;
        l.urls[0].rule = UrlRule::Exact;
    }
    items.push(base(
        "age",
        ItemKind::AgeKey(AgeKey {
            identity: s("AGE-SECRET-KEY-1XYZ"),
            recipient: "age1abc".into(),
        }),
    ));
    let exported = export_cxf(&items, Timestamp(0))?;
    let messages: Vec<String> = exported
        .warnings
        .iter()
        .map(|w| w.kind.to_string())
        .collect();
    assert!(
        messages
            .iter()
            .any(|m| m.contains("passkey for example.com not exported"))
    );
    assert!(messages.iter().any(|m| m.contains("URL match rules")));
    assert!(messages.iter().any(|m| m.contains("custom fields")));
    let imported = run(&exported.bytes)?;
    let ItemKind::Login(l) = &imported.items[0].kind else {
        return Err("not a login".into());
    };
    assert!(l.passkeys.is_empty());
    let age = find(&imported.items, "age")?;
    assert!(
        age.custom
            .iter()
            .any(|f| f.value.expose() == "AGE-SECRET-KEY-1XYZ")
    );
    Ok(())
}

#[test]
fn android_apps_round_trip_as_androidapp_urls() -> TestResult {
    let login = Login {
        urls: vec![
            UrlMatch {
                url: "https://example.com".into(),
                rule: UrlRule::Domain,
            },
            UrlMatch {
                url: "androidapp://com.example.mail".into(),
                rule: UrlRule::Exact,
            },
        ],
        username: Some("ann".into()),
        password: Some(s("pw")),
        ..Login::default()
    };
    let items = [base("Mail", ItemKind::Login(login.clone()))];
    let exported = export_cxf(&items, Timestamp(0))?;
    assert!(exported.warnings.is_empty(), "{:?}", exported.warnings);
    let json: Value = serde_json::from_slice(&exported.bytes)?;
    let scope = &json["accounts"][0]["items"][0]["scope"];
    assert_eq!(scope["urls"], json!(["https://example.com"]));
    assert_eq!(scope["androidApps"][0]["bundleId"], "com.example.mail");
    let imported = run(&exported.bytes)?;
    let ItemKind::Login(back) = &imported.items[0].kind else {
        return Err("not a login".into());
    };
    assert_eq!(back.urls, login.urls);
    Ok(())
}
