//! Spec example (Appendix A of CXF v1.0 RD 2025-03-13).

use rs_pass_model::{ItemKind, SecretText, Timestamp, UrlMatch, UrlRule};

use super::{FIXTURE, TestResult, assert_signs, find, has_warning, public_of, run};

#[test]
fn spec_example_maps_every_credential_type() -> TestResult {
    let imported = run(FIXTURE)?;
    assert_eq!(imported.items.len(), 14);

    let github = find(&imported.items, "GitHub Login")?;
    let ItemKind::Login(l) = &github.kind else {
        return Err("GitHub not a login".into());
    };
    assert_eq!(l.username.as_deref(), Some("johndoe"));
    assert_eq!(
        l.password.as_ref().map(SecretText::expose),
        Some("securepassword123")
    );
    assert_eq!(
        l.urls,
        [UrlMatch {
            url: "https://github.com".into(),
            rule: UrlRule::Domain
        }]
    );
    let totp = l.totp.as_ref().map(SecretText::expose).unwrap_or_default();
    assert!(
        totp.contains("algorithm=SHA256") && totp.contains("issuer=Google"),
        "{totp}"
    );
    assert_eq!(github.tags, ["development", "git", "work", "Work Accounts"]);
    assert_eq!(github.created, Timestamp(1_705_142_400_000));
    assert!(github.custom.iter().any(|f| f.label == "Subtitle"));

    let card = find(&imported.items, "Visa Credit Card")?;
    let ItemKind::Card(c) = &card.kind else {
        return Err("Visa not a card".into());
    };
    assert_eq!(
        c.number.as_ref().map(SecretText::expose),
        Some("4111111111111111")
    );
    assert_eq!(
        (c.expiry.as_deref(), c.brand.as_deref()),
        (Some("08/2027"), Some("Visa"))
    );
    assert!(
        card.custom
            .iter()
            .any(|f| f.label == "Valid from" && f.value.expose() == "2024-02")
    );

    let wifi = find(&imported.items, "Wifi")?;
    let ItemKind::Wifi(network) = &wifi.kind else {
        return Err("not a Wi-Fi network".into());
    };
    assert_eq!(
        network.password.as_ref().map(SecretText::expose),
        Some("mypassword123")
    );
    assert_eq!(network.ssid.as_deref(), Some("Home_Network"));
    assert_eq!(network.hidden, Some(false));
    Ok(())
}

#[test]
fn spec_example_identities_notes_and_gaps() -> TestResult {
    let imported = run(FIXTURE)?;
    let ItemKind::Identity(home) = &find(&imported.items, "House Address")?.kind else {
        return Err("address not an identity".into());
    };
    assert_eq!(home.phone.as_deref(), Some("+1-555-123-4567"));
    assert_eq!(
        home.address.as_ref().and_then(|a| a.region.as_deref()),
        Some("CA")
    );
    let ItemKind::Identity(name) = &find(&imported.items, "John Doe")?.kind else {
        return Err("person not an identity".into());
    };
    assert_eq!(
        (name.first_name.as_deref(), name.last_name.as_deref()),
        (Some("John"), Some("Doe"))
    );
    assert!(matches!(
        &find(&imported.items, "Passport")?.kind,
        ItemKind::IdDocument(d) if d.kind.as_deref() == Some("passport") && d.number.as_ref().map(SecretText::expose) == Some("A12345678")
    ));

    let ItemKind::Note(alarm) = &find(&imported.items, "Home alarm")?.kind else {
        return Err("alarm not a note".into());
    };
    assert!(alarm.body.expose().starts_with("some instruction"));
    let ItemKind::Login(generated) = &find(&imported.items, "Generated Password")?.kind else {
        return Err("generated password not a login".into());
    };
    assert_eq!(
        generated.password.as_ref().map(SecretText::expose),
        Some("KozyS!cf#Nc9C799")
    );

    // The spec's SSH key is base64 of PEM text, not PKCS#8; the attachment has no content.
    assert!(has_warning(&imported, "SSH Key", "SSH key not imported"));
    assert!(has_warning(&imported, "ID card", "attachment"));
    for w in &imported.warnings {
        assert!(
            !w.kind.to_string().contains("securepassword123")
                && !w.kind.to_string().contains("4111")
        );
    }
    Ok(())
}

#[test]
fn spec_example_passkey_signs() -> TestResult {
    let imported = run(FIXTURE)?;
    let item = find(&imported.items, "WebAuthn.io")?;
    let ItemKind::Login(l) = &item.kind else {
        return Err("not a login".into());
    };
    let mut passkey = l.passkeys.first().cloned().ok_or("no passkey")?;
    assert_eq!(
        (passkey.rp_id.as_str(), passkey.user_name.as_str()),
        ("webauthn.io", "johndoe")
    );
    assert_eq!((passkey.sign_count, passkey.created), (0, item.created));
    let public = public_of(passkey.private_key.expose())?;
    assert_signs(&mut passkey, "https://webauthn.io", &public)
}
