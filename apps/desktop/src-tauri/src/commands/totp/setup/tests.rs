use super::{apply, cancel, finish_search, hold, hold_latest, pending};
use crate::commands::tests::{PASSWORD, login, session};
use crate::commands::{items, vault, vaults};
use crate::error::{CommandResult, ErrorCode};
use crate::item_view::{ItemFilter, TEST_NOW, parse_id};
use secrecy::SecretString;

const LINK: &str = "otpauth://totp/GitHub:octo?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";

#[test]
fn link_waits_for_unlock_and_replaces_a_code_only_when_asked() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = items::create(&s, &login(None))?;
    s.lock();
    super::hold(&s, LINK)?;
    // Arrived while locked: kept through the lock until the UI showed it.
    assert_eq!(super::pending(&s, "").unwrap_err().code, ErrorCode::Locked);
    vault::unlock(&s, &SecretString::from(PASSWORD), None)?;
    let shown = super::pending(&s, "")?.expect("pending");
    assert_eq!(shown.issuer.as_deref(), Some("GitHub"));
    assert!(shown.logins[0].target.id == id && shown.logins[0].has_code);

    let refused =
        super::apply(&s, &shown.request_id, Some(&shown.logins[0].target), false).unwrap_err();
    assert_eq!(refused.code, ErrorCode::InvalidInput);
    super::apply(&s, &shown.request_id, Some(&shown.logins[0].target), true)?;
    assert!(super::pending(&s, "")?.is_none());
    assert_eq!(
        items::history(&s, &id)?.len(),
        1,
        "the version with the old code"
    );

    super::hold(&s, LINK)?;
    super::pending(&s, "")?;
    s.lock();
    vault::unlock(&s, &SecretString::from(PASSWORD), None)?;
    assert!(
        super::pending(&s, "")?.is_none(),
        "a shown link ends with the lock"
    );
    Ok(())
}

#[test]
fn old_decisions_cannot_consume_or_dismiss_the_next_request() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = items::create(&s, &login(None))?;
    let mut empty = login(None);
    empty.secrets.clear();
    let second = items::create(&s, &empty)?;
    hold(&s, LINK)?;
    let first = pending(&s, "")?.unwrap();
    let a = first.request_id.clone();
    let new_link = LINK.replace("octo", "second");
    assert!(hold_latest(
        &s,
        &[
            LINK.parse().unwrap(),
            new_link.parse().unwrap(),
            "otpauth://invalid".parse().unwrap()
        ]
    ));
    for login in &first.logins {
        assert!(apply(&s, &a, Some(&login.target), login.has_code).is_err());
    }
    assert!(apply(&s, &a, None, false).is_err());
    assert!(cancel(&s, &a).is_err());
    let b = s.pending_code().as_ref().unwrap().id.clone();
    assert!(apply(&s, &b, None, false).is_err(), "not yet shown");
    assert!(cancel(&s, &b).is_err());
    assert!(finish_search(&s, s.generation(), first)?.is_none());
    let shown = pending(&s, "")?.unwrap();
    assert_eq!(shown.account.as_deref(), Some("second"));
    assert_eq!(shown.request_id, b);
    assert!(!hold_latest(&s, &["otpauth://invalid".parse().unwrap()]));
    assert!(
        s.hold_setup(LINK, Some(("late".into(), crate::item_view::now().0)))
            .is_err()
    );
    for login in &shown.logins {
        assert!(apply(&s, &a, Some(&login.target), login.has_code).is_err());
    }
    assert!(apply(&s, &a, None, false).is_err());
    assert!(cancel(&s, &a).is_err());
    assert_eq!(pending(&s, "")?.unwrap().request_id, b);
    assert_eq!(items::list(&s, &ItemFilter::default())?.len(), 2);
    assert!(items::history(&s, &id)?.is_empty());
    assert!(items::history(&s, &second)?.is_empty());
    let target = &shown
        .logins
        .iter()
        .find(|i| i.target.id == second)
        .unwrap()
        .target;
    apply(&s, &b, Some(target), false)?;
    assert!(apply(&s, &b, Some(target), false).is_err());
    assert_eq!(items::history(&s, &second)?.len(), 1);
    Ok(())
}

#[test]
fn changed_or_trashed_login_requires_a_fresh_choice_in_the_selected_vault() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    let pw = SecretString::from(PASSWORD);
    vault::create(&s, &pw)?;
    let old = vaults::add(&s, "Work")?.id;
    let id = items::create_in(&s, &login(None), Some(&old))?;
    let new = vaults::recreate::recreate(&s, old.parse().unwrap(), &pw)?
        .vault
        .id;
    let key = format!("{new}:{id}");
    hold(&s, LINK)?;
    let shown = pending(&s, "")?.unwrap();
    assert_eq!(shown.logins.len(), 1);
    let request = &shown.request_id;
    let target = &shown.logins[0].target;
    assert_eq!(target.vault_id, new);
    let mut changed = login(None);
    changed.secrets.insert(
        "totp".into(),
        serde_json::from_str("\"JBSWY3DPEHPK3PXP\"").unwrap(),
    );
    items::update(&s, &key, &changed)?;
    assert_eq!(
        apply(&s, request, Some(target), true).unwrap_err().code,
        ErrorCode::ItemChanged
    );
    let fresh = pending(&s, "")?.unwrap();
    s.with_vault_id(new.parse().unwrap(), |v| Ok(v.trash(parse_id(&id)?)?))?;
    assert!(apply(&s, request, Some(&fresh.logins[0].target), true).is_err());
    assert!(pending(&s, "")?.unwrap().logins.is_empty());
    s.with_vault_id(new.parse().unwrap(), |v| Ok(v.restore(parse_id(&id)?)?))?;
    let latest = pending(&s, "")?.unwrap();
    apply(&s, request, Some(&latest.logins[0].target), true)?;
    assert!(items::history(&s, &format!("{old}:{id}"))?.is_empty());
    assert!(pending(&s, "")?.is_none());
    Ok(())
}

#[test]
fn both_entries_use_the_original_deadline_across_search_and_reopening() -> CommandResult<()> {
    const START: i64 = 1_800_000_000_000;
    for cold in [false, true] {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let pw = SecretString::from(PASSWORD);
        vault::create(&s, &pw)?;
        s.lock();
        TEST_NOW.set(Some(START));
        if !cold {
            hold(&s, LINK)?;
        }
        TEST_NOW.set(Some(START + 9 * 60_000));
        vault::unlock(&s, &pw, None)?;
        if cold {
            s.hold_setup(LINK, Some(("receipt".into(), START)))?;
        }
        let shown = pending(&s, "")?.unwrap();
        if cold {
            assert_eq!(shown.request_id, "receipt");
        }
        assert_eq!(shown.remaining_ms, 60_000);
        TEST_NOW.set(Some(START + 9 * 60_000 + 5_000));
        let next = finish_search(&s, s.generation(), shown)?.unwrap();
        assert_eq!(next.remaining_ms, 55_000);
        let reopened = pending(&s, "other")?.unwrap();
        assert_eq!(reopened.remaining_ms, 55_000);
        TEST_NOW.set(Some(START + 11 * 60_000));
        assert!(finish_search(&s, s.generation(), next)?.is_none());
        assert!(pending(&s, "")?.is_none());
        assert!(apply(&s, &reopened.request_id, None, false).is_err());
        let late = session(&dir);
        assert!(late.hold_setup(LINK, Some(("late".into(), START))).is_err());
        assert!(late.pending_code().is_none());
        TEST_NOW.set(None);
    }
    Ok(())
}

#[test]
fn late_search_cannot_cross_lock_or_clear_a_newer_request() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    let pw = SecretString::from(PASSWORD);
    vault::create(&s, &pw)?;
    hold(&s, LINK)?;
    let generation = s.generation();
    let stale = pending(&s, "")?.unwrap();
    s.lock();
    vault::unlock(&s, &pw, None)?;
    hold(&s, LINK)?;
    assert_eq!(
        finish_search(&s, generation, stale).unwrap_err().code,
        ErrorCode::Locked
    );
    let new = pending(&s, "")?.unwrap();
    cancel(&s, &new.request_id)?;
    assert!(pending(&s, "")?.is_none());
    Ok(())
}
