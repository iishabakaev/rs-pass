use std::time::Duration;

use rs_pass_model::{ItemId, SecretText};
use rs_pass_vault::Vault;
use secrecy::SecretString;

use crate::commands::tests::{PASSWORD, login, session};
use crate::commands::{items, totp, vault};
use crate::error::{CommandResult, ErrorCode};
use crate::item_view::{self, ItemInput, Kind};
use crate::state::Session;

const URI: &str = "otpauth://hotp/test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0";

mod custom;

fn input(kind: Kind, uri: &str) -> ItemInput {
    let mut input = login(Some("password"));
    input.kind = kind;
    input.secrets.clear();
    let field = if kind == Kind::Totp { "uri" } else { "totp" };
    input.secrets.insert(
        field.to_owned(),
        serde_json::from_value(serde_json::Value::String(uri.to_owned())).expect("secret input"),
    );
    input
}

fn stored_uri(s: &Session, id: ItemId) -> CommandResult<SecretText> {
    s.with_item_vault(id, |v| Ok(item_view::totp_source(&v.get(id)?)?.clone()))
}

#[test]
fn hotp_details_and_passive_code_calls_never_consume() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    for kind in [Kind::Login, Kind::Totp] {
        let id = items::create(&s, &input(kind, URI))?;
        let key = item_view::parse_id(&id)?;
        assert!(items::get(&s, &id)?.hotp);
        assert!(super::authority(&s, key)?.primary);
        assert_eq!(
            totp::code(&s, &id).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            items::reveal(&s, &id, item_view::TOTP_CODE_FIELD)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        assert_eq!(stored_uri(&s, key)?.expose(), URI);
        s.with_item_vault(key, |v| {
            assert!(v.history(key)?.is_empty(), "no passive revision");
            Ok(())
        })?;
    }
    let time_based = items::create(&s, &login(None))?;
    assert!(!items::get(&s, &time_based)?.hotp);
    Ok(())
}

#[test]
fn hotp_copy_delivers_only_after_persistence_and_uses_clipboard_timeout() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    for kind in [Kind::Login, Kind::Totp] {
        let id = items::create(&s, &input(kind, URI))?;
        let key = item_view::parse_id(&id)?;
        super::consume_and_copy(&s, key, |code, delay| {
            assert_eq!(code.as_str(), "755224");
            assert_eq!(
                delay,
                Duration::from_secs(s.settings().clipboard_clear_seconds.into())
            );
            // A separate connection proves COMMIT, without reacquiring the account mutex
            // that intentionally covers the clipboard write.
            let vault_id = Vault::peek_id(&s.vault_path)?;
            let secret_key = s.key_store.load(vault_id)?.expect("stored key");
            let reader = Vault::unlock(&s.vault_path, &SecretString::from(PASSWORD), &secret_key)?;
            let stored = reader.get(key)?;
            assert!(
                item_view::totp_source(&stored)?
                    .expose()
                    .ends_with("counter=1")
            );
            assert_eq!(reader.history(key)?.len(), 1);
            Ok(())
        })?;
        super::consume_and_copy(&s, key, |code, _| {
            assert_eq!(code.as_str(), "287082");
            Ok(())
        })?;
        assert!(stored_uri(&s, key)?.expose().ends_with("counter=2"));
    }
    Ok(())
}

#[test]
fn failed_clipboard_delivery_skips_one_counter_without_retrying() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = items::create(&s, &input(Kind::Login, URI))?;
    let key = item_view::parse_id(&id)?;
    let failed = super::consume_and_copy(&s, key, |code, _| {
        assert_eq!(code.as_str(), "755224");
        Err(ErrorCode::Internal.into())
    })
    .unwrap_err();
    assert_eq!(failed.code, ErrorCode::Internal);
    assert!(stored_uri(&s, key)?.expose().ends_with("counter=1"));
    super::consume_and_copy(&s, key, |code, _| {
        assert_eq!(code.as_str(), "287082");
        Ok(())
    })?;
    Ok(())
}

#[test]
fn unavailable_hotp_never_touches_clipboard() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let exhausted = URI.replace("counter=0", "counter=18446744073709551615");
    let full = items::create(&s, &input(Kind::Totp, &exhausted))?;
    assert!(!super::authority(&s, item_view::parse_id(&full)?)?.primary);
    let time_based = items::create(&s, &login(None))?;
    let trashed = items::create(&s, &input(Kind::Login, URI))?;
    let key = item_view::parse_id(&trashed)?;
    s.with_item_vault(key, |v| Ok(v.trash(key)?))?;
    for id in [full, time_based, trashed, ItemId::new_random().to_string()] {
        let key = item_view::parse_id(&id)?;
        assert!(
            super::consume_and_copy(&s, key, |_, _| panic!("must not copy")).is_err(),
            "unavailable code"
        );
    }
    let live = items::create(&s, &input(Kind::Login, URI))?;
    s.lock();
    let denied = super::consume_and_copy(&s, item_view::parse_id(&live)?, |_, _| {
        panic!("locked must not copy")
    })
    .unwrap_err();
    assert_eq!(denied.code, ErrorCode::Locked);
    Ok(())
}

#[test]
fn desktop_copy_stops_after_hotp_authority_moves() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let folder = tempfile::tempdir().expect("folder");
    let s = session(&dir);
    let password = SecretString::from(PASSWORD);
    vault::create(&s, &password)?;
    let id = item_view::parse_id(&items::create(&s, &input(Kind::Login, URI))?)?;
    let vault_id = Vault::peek_id(&s.vault_path)?;
    let secret = s.key_store.load(vault_id)?.expect("stored key");
    s.with_item_vault(id, |vault| {
        vault.sync_attach(folder.path())?;
        vault.sync_now()?;
        Ok(())
    })?;
    let mut peer = Vault::join(folder.path(), &dir.path().join("peer"), &password, &secret)?;
    let peer_id = peer
        .devices()?
        .into_iter()
        .find(|device| device.current)
        .unwrap()
        .id;
    s.with_item_vault(id, |vault| Ok(vault.sync_now().map(drop)?))?;
    let before = super::authority(&s, id)?;
    assert!(before.current && before.primary);
    assert_eq!(before.targets[0].id, peer_id.to_string());
    super::consume_and_copy(&s, id, |code, _| {
        assert_eq!(code.as_str(), "755224");
        Ok(())
    })?;
    s.with_item_vault(id, |vault| Ok(vault.transfer_hotp(id, peer_id)?))?;
    let after = super::authority(&s, id)?;
    assert!(!after.current && !after.primary && after.targets.is_empty());
    assert!(!peer.can_generate_hotp(id, None)?);
    assert_eq!(after.device.id, peer_id.to_string());
    assert_eq!(
        super::consume_and_copy(&s, id, |_, _| panic!("must not copy"))
            .unwrap_err()
            .code,
        ErrorCode::HotpUnavailable,
    );
    s.with_item_vault(id, |vault| Ok(vault.sync_now().map(drop)?))?;
    assert_eq!(peer.sync_now()?.errors.len(), 0);
    assert!(!super::authority(&s, id)?.primary);
    assert!(peer.can_generate_hotp(id, None)?);
    assert_eq!(peer.consume_hotp(id)?.counter, 1);
    Ok(())
}
