use rs_pass_model::{Item, ItemId, ItemKind, Login, SecretText, Timestamp, Totp};
use secrecy::{ExposeSecret as _, SecretString};

use crate::{Error, Result, Vault};

mod diagnostics;

const URI: &str = "otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0";

fn setup() -> Result<(tempfile::TempDir, Vault, ItemId)> {
    let dir = tempfile::tempdir().map_err(|error| Error::KeyStore(error.to_string()))?;
    let (mut vault, _) =
        Vault::create_for_tests(&dir.path().join("v"), &SecretString::from("correct horse"))?;
    let item = Item {
        id: ItemId::new_random(),
        vault_id: vault.id(),
        title: "ACME".into(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(1),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind: ItemKind::Totp(Totp {
            issuer: None,
            account: None,
            uri: SecretText::from(URI.to_owned()),
        }),
    };
    let id = item.id;
    vault.put(item)?;
    Ok((dir, vault, id))
}

#[test]
fn failed_commit_returns_no_code_and_preserves_counter_and_memory() -> Result<()> {
    let (_dir, mut vault, id) = setup()?;
    let clock = vault.clock;
    // The insert succeeds; its deferred constraint deliberately fails only at COMMIT.
    vault.store.conn().execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TABLE hotp_parent (id INTEGER PRIMARY KEY);
         CREATE TABLE hotp_child (parent INTEGER REFERENCES hotp_parent(id)
             DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER reject_hotp_commit AFTER INSERT ON records BEGIN
             INSERT INTO hotp_child VALUES (1);
         END;",
    )?;
    assert!(matches!(vault.consume_hotp(id), Err(Error::Storage(_))));
    assert_eq!(vault.clock, clock);
    assert!(vault.store.conn().is_autocommit());
    assert!(vault.history(id)?.is_empty());
    let ItemKind::Totp(stored) = vault.get(id)?.kind else {
        panic!("OTP item");
    };
    assert_eq!(stored.uri.expose(), URI);
    vault
        .store
        .conn()
        .execute_batch("DROP TRIGGER reject_hotp_commit")?;
    assert_eq!(vault.consume_hotp(id)?.counter, 0);
    Ok(())
}

#[test]
fn nested_transaction_is_refused_before_counter_changes() -> Result<()> {
    let (_dir, mut vault, id) = setup()?;
    vault.store.begin_batch()?;
    assert!(matches!(vault.consume_hotp(id), Err(Error::Storage(_))));
    vault.store.end_batch(false)?;
    assert!(vault.history(id)?.is_empty());
    assert_eq!(vault.consume_hotp(id)?.counter, 0);
    Ok(())
}

#[test]
fn legacy_custom_counter_survives_failed_commit_and_keeps_metadata() -> Result<()> {
    use rs_pass_model::{CustomField, CustomKind};

    use super::CustomHotpField;

    let (_dir, mut vault, id) = setup()?;
    let mut item = vault.get(id)?;
    item.custom.push(CustomField {
        id: None,
        label: " Legacy/Token] ".into(),
        kind: CustomKind::Totp,
        value: SecretText::from(URI.to_owned()),
        section: Some("Keep section".into()),
    });
    assert!(matches!(
        CustomHotpField::for_field(&item, &item.custom[0]),
        Some(CustomHotpField::Label(" Legacy/Token] "))
    ));
    // Pre-ID records have no custom UUID; `put` would assign one.
    vault.write(item)?;
    let source = CustomHotpField::Label(" Legacy/Token] ");
    for label in ["", "Legacy/Token]", " legacy/token] "] {
        assert!(matches!(
            vault.consume_custom_hotp(id, CustomHotpField::Label(label)),
            Err(Error::NoHotp)
        ));
    }
    let clock = vault.clock;
    let history = vault.history(id)?.len();
    vault.store.conn().execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TABLE custom_hotp_parent (id INTEGER PRIMARY KEY);
         CREATE TABLE custom_hotp_child (parent INTEGER REFERENCES custom_hotp_parent(id)
             DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER reject_custom_hotp_commit AFTER INSERT ON records BEGIN
             INSERT INTO custom_hotp_child VALUES (1);
         END;",
    )?;
    assert!(matches!(
        vault.consume_custom_hotp(id, source),
        Err(Error::Storage(_))
    ));
    assert!(vault.store.conn().is_autocommit());
    assert_eq!(vault.clock, clock);
    assert_eq!(vault.history(id)?.len(), history);
    assert_eq!(vault.get(id)?.custom[0].value.expose(), URI);
    vault
        .store
        .conn()
        .execute_batch("DROP TRIGGER reject_custom_hotp_commit")?;
    assert_eq!(vault.consume_custom_hotp(id, source)?.counter, 0);
    let stored = vault.get(id)?;
    assert_eq!(stored.custom[0].id, None);
    assert_eq!(stored.custom[0].label, " Legacy/Token] ");
    assert_eq!(stored.custom[0].section.as_deref(), Some("Keep section"));
    assert!(stored.custom[0].value.expose().ends_with("counter=1"));
    vault.trash(id)?;
    assert!(
        matches!(vault.consume_custom_hotp(id, source), Err(Error::NotFound(found)) if found == id)
    );
    Ok(())
}

#[test]
fn login_consumption_checks_latest_kind_after_reserving_the_writer() -> Result<()> {
    let (dir, mut writer, id) = setup()?;
    let mut login = writer.get(id)?;
    login.kind = ItemKind::Login(Login {
        totp: Some(SecretText::from(URI.to_owned())),
        ..Login::default()
    });
    writer.put(login)?;
    let mut stale_login = Vault::unlock_with_key(&dir.path().join("v"), writer.kek())?;
    let mut standalone = writer.get(id)?;
    standalone.kind = ItemKind::Totp(Totp {
        issuer: None,
        account: None,
        uri: SecretText::from(URI.to_owned()),
    });
    writer.put(standalone)?;
    let before = writer.history(id)?.len();
    assert!(matches!(
        stale_login.consume_login_hotp(id),
        Err(Error::NoHotp)
    ));
    let ItemKind::Totp(stored) = writer.get(id)?.kind else {
        panic!("latest standalone item");
    };
    assert_eq!(stored.uri.expose(), URI);
    assert_eq!(writer.history(id)?.len(), before);
    let mut stale_standalone = Vault::unlock_with_key(&dir.path().join("v"), writer.kek())?;
    let mut login = writer.get(id)?;
    login.kind = ItemKind::Login(Login {
        totp: Some(SecretText::from(URI.to_owned())),
        ..Login::default()
    });
    writer.put(login)?;
    assert_eq!(stale_standalone.consume_login_hotp(id)?.counter, 0);
    let ItemKind::Login(stored) = writer.get(id)?.kind else {
        panic!("latest login item");
    };
    assert!(
        stored
            .totp
            .as_ref()
            .expect("HOTP")
            .expose()
            .ends_with("counter=1")
    );
    Ok(())
}

#[test]
fn destination_checked_consumption_still_releases_nothing_on_failed_commit() -> Result<()> {
    use rs_pass_model::{UrlMatch, UrlRule};

    let (_dir, mut vault, id) = setup()?;
    let mut item = vault.get(id)?;
    item.kind = ItemKind::Login(Login {
        urls: vec![
            UrlMatch {
                url: "https://example.com".into(),
                rule: UrlRule::Domain,
            },
            UrlMatch {
                url: "androidapp://com.example.app".into(),
                rule: UrlRule::Exact,
            },
        ],
        totp: Some(SecretText::from(URI.to_owned())),
        ..Login::default()
    });
    vault.put(item)?;
    let history = vault.history(id)?.len();
    let clock = vault.clock;
    vault.store.conn().execute_batch(
        "PRAGMA foreign_keys = ON;
         CREATE TABLE fill_hotp_parent (id INTEGER PRIMARY KEY);
         CREATE TABLE fill_hotp_child (parent INTEGER REFERENCES fill_hotp_parent(id)
             DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER reject_fill_hotp_commit AFTER INSERT ON records BEGIN
             INSERT INTO fill_hotp_child VALUES (1);
         END;",
    )?;
    assert!(matches!(
        vault.consume_login_hotp_for_url(id, "https://example.com/login"),
        Err(Error::Storage(_))
    ));
    assert!(matches!(
        vault.consume_login_hotp_for_app(id, "com.example.app"),
        Err(Error::Storage(_))
    ));
    assert_eq!(vault.clock, clock);
    assert_eq!(vault.history(id)?.len(), history);
    let ItemKind::Login(stored) = vault.get(id)?.kind else {
        panic!("login fixture");
    };
    assert_eq!(stored.totp.as_ref().expect("HOTP").expose(), URI);
    vault
        .store
        .conn()
        .execute_batch("DROP TRIGGER reject_fill_hotp_commit")?;
    assert_eq!(
        vault
            .consume_login_hotp_for_url(id, "https://example.com/login")?
            .value
            .expose_secret(),
        "755224"
    );
    assert_eq!(
        vault
            .consume_login_hotp_for_app(id, "com.example.app")?
            .value
            .expose_secret(),
        "287082"
    );
    Ok(())
}
