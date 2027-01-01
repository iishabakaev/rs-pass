//! Save-login rules shared by the desktop bridge and the mobile autofill providers
//! (`docs/tech/browser-extension.md` § Saving logins).

use rs_pass_model::{ItemKind, SecretText, UrlRule};
use rs_pass_vault::{Error, LoginMatch, Result, Vault, check_login, login_elsewhere, new_login};
use secrecy::SecretString;

const SITE: &str = "https://www.shop.test/login";

fn vault() -> Result<(tempfile::TempDir, Vault)> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let (vault, _) =
        Vault::create_for_tests(&dir.path().join("v.rspass"), &SecretString::from("pw"))?;
    Ok((dir, vault))
}

#[test]
fn stored_changed_and_new_logins() -> Result<()> {
    let (_dir, mut v) = vault()?;
    let item = new_login(
        "https://shop.test",
        "Ann",
        "old",
        Some(" Shop "),
        UrlRule::Domain,
    )
    .ok_or(Error::Format)?;
    let id = item.id;
    v.put(item)?;
    let vaults = std::slice::from_ref(&v);
    assert_eq!(
        check_login(vaults, SITE, " ann ", "old")?,
        LoginMatch::Stored
    );
    let LoginMatch::Update { item, title, .. } = check_login(vaults, SITE, "ann", "new")? else {
        return Err(Error::Format);
    };
    assert_eq!((item, title.as_str()), (id, "Shop"));
    assert_eq!(check_login(vaults, SITE, "bob", "new")?, LoginMatch::New);
    assert!(matches!(
        check_login(vaults, SITE, "ann", ""),
        Err(Error::Format)
    ));
    Ok(())
}

#[test]
fn a_shared_base_domain_does_not_authorize_a_password_update() -> Result<()> {
    let (_dir, mut v) = vault()?;
    let awx = "https://awx.infra.test.example.com/#/login";
    let dashboard = "https://platform.test.example.com/os-dashboards/app/home#/";
    let item = new_login(awx, "admin", "old", Some("AWX"), UrlRule::Domain).ok_or(Error::Format)?;
    let id = item.id;
    v.put(item)?;

    let vaults = std::slice::from_ref(&v);
    assert_eq!(
        check_login(vaults, dashboard, "admin", "old")?,
        LoginMatch::Stored
    );
    assert_eq!(
        check_login(vaults, dashboard, "admin", "new")?,
        LoginMatch::New
    );
    assert!(matches!(
        v.set_login_password(id, dashboard, "admin", "new"),
        Err(Error::UrlMismatch)
    ));

    let item =
        new_login(dashboard, "admin", "other", None, UrlRule::Domain).ok_or(Error::Format)?;
    let dashboard_id = item.id;
    v.put(item)?;
    assert!(matches!(
        check_login(std::slice::from_ref(&v), dashboard, "admin", "new")?,
        LoginMatch::Update { item, .. } if item == dashboard_id
    ));
    Ok(())
}

#[test]
fn new_login_is_titled_by_the_host_and_updates_check_the_site() -> Result<()> {
    let (_dir, mut v) = vault()?;
    let item = new_login(SITE, " bob ", "pw", None, UrlRule::Domain).ok_or(Error::Format)?;
    assert_eq!(item.title, "shop.test");
    let ItemKind::Login(l) = &item.kind else {
        return Err(Error::Format);
    };
    assert_eq!(l.username.as_deref(), Some("bob"));
    assert_eq!(l.urls[0].url, "https://www.shop.test");
    assert!(new_login("not a url", "bob", "pw", None, UrlRule::Domain).is_none());
    let id = item.id;
    v.put(item)?;
    assert!(matches!(
        v.set_login_password(id, "https://other.test", "bob", "x"),
        Err(Error::UrlMismatch)
    ));
    assert!(matches!(
        v.set_login_password(id, SITE, "alice", "new"),
        Err(Error::NotFound(_))
    ));
    v.set_login_password(id, SITE, " BOB ", "new")?;
    let ItemKind::Login(l) = v.get(id)?.kind else {
        return Err(Error::Format);
    };
    assert_eq!(l.password.as_ref().map(SecretText::expose), Some("new"));
    assert_eq!(l.password_history.len(), 1);
    Ok(())
}

#[test]
fn android_app_logins_are_saved_and_found_by_package() -> Result<()> {
    let (_dir, mut v) = vault()?;
    let app = "androidapp://com.example.mail";
    let item = new_login(app, "ann", "old", None, UrlRule::Domain).ok_or(Error::Format)?;
    assert_eq!(item.title, "com.example.mail");
    let ItemKind::Login(l) = &item.kind else {
        return Err(Error::Format);
    };
    assert_eq!(
        (l.urls[0].url.as_str(), l.urls[0].rule),
        (app, UrlRule::Exact)
    );
    let id = item.id;
    v.put(item)?;
    let vaults = std::slice::from_ref(&v);
    assert_eq!(check_login(vaults, app, "ann", "old")?, LoginMatch::Stored);
    assert!(matches!(
        check_login(vaults, app, "ann", "new")?,
        LoginMatch::Update { item, .. } if item == id
    ));
    assert_eq!(
        check_login(vaults, "androidapp://com.example.other", "ann", "new")?,
        LoginMatch::New
    );
    assert!(matches!(
        v.set_login_password(id, "androidapp://com.example.other", "ann", "x"),
        Err(Error::UrlMismatch)
    ));
    v.set_login_password(id, app, "ann", "new")?;
    Ok(())
}

#[test]
fn filling_on_another_site_adds_it_once_then_the_login_matches() -> Result<()> {
    let (_dir, mut v) = vault()?;
    let item =
        new_login("https://shop.test", "ann", "pw", None, UrlRule::Domain).ok_or(Error::Format)?;
    let id = item.id;
    v.put(item)?;
    let other = "https://accounts.other.test/v3/signin?x=1";
    assert_eq!(v.rank(other).len(), 0);

    assert!(v.add_login_site(id, other)?);
    assert!(!v.add_login_site(id, other)?);
    assert!(!v.add_login_site(id, SITE)?);
    let ItemKind::Login(l) = &v.get(id)?.kind else {
        return Err(Error::Format);
    };
    let urls: Vec<_> = l.urls.iter().map(|u| (u.url.as_str(), u.rule)).collect();
    assert_eq!(
        urls,
        [
            ("https://shop.test", UrlRule::Domain),
            ("https://accounts.other.test", UrlRule::Domain)
        ]
    );
    assert_eq!(v.rank(other).len(), 1);
    assert!(matches!(
        v.add_login_site(id, "chrome://settings"),
        Err(Error::Format)
    ));
    Ok(())
}

#[test]
fn typed_login_of_another_site_points_to_the_login_holding_it() -> Result<()> {
    let (_dir, mut v) = vault()?;
    let item = new_login(
        "https://shop.test",
        "Ann",
        "pw",
        Some("Shop"),
        UrlRule::Domain,
    )
    .ok_or(Error::Format)?;
    let id = item.id;
    v.put(item)?;
    let vaults = std::slice::from_ref(&v);
    let other = "https://accounts.other.test/signin";
    assert_eq!(check_login(vaults, other, "ann", "pw")?, LoginMatch::New);

    let found = login_elsewhere(vaults, " ann ", "pw")?.ok_or(Error::Format)?;
    assert_eq!((found.item, found.title.as_str()), (id, "Shop"));
    assert_eq!(login_elsewhere(vaults, "ann", "other")?, None);
    assert_eq!(login_elsewhere(vaults, "bob", "pw")?, None);
    assert_eq!(login_elsewhere(vaults, " ", "pw")?, None);
    assert!(matches!(
        v.confirm_login_site(id, other, "ann", "PW"),
        Err(Error::NotFound(_))
    ));
    assert!(v.confirm_login_site(id, other, " ann ", "pw")?);
    Ok(())
}

#[test]
fn stale_session_observes_saved_login_and_skips_identical_password() -> Result<()> {
    let (dir, first) = vault()?;
    let mut second = Vault::unlock_with_key(&dir.path().join("v.rspass"), first.kek())?;
    let login = new_login(SITE, "ann", "B", None, UrlRule::Host).ok_or(Error::Format)?;
    let id = login.id;
    second.put(login)?;
    let before = second.current_revision(id)?.hlc;
    second.set_login_password(id, SITE, "ann", "B")?;
    assert_eq!(second.current_revision(id)?.hlc, before);
    assert_eq!(check_login(&[first], SITE, "ann", "B")?, LoginMatch::Stored);
    Ok(())
}

#[test]
fn archived_login_remains_readable_but_is_never_an_update_target() -> Result<()> {
    let (dir, anchor) = vault()?;
    let mut original = anchor.create_vault(anchor.kek(), dir.path(), "shared")?;
    let login = new_login(SITE, "ann", "A", None, UrlRule::Host).ok_or(Error::Format)?;
    let id = login.id;
    original.put(login)?;
    let next = original.recreate(anchor.kek(), dir.path())?.vault;
    assert!(matches!(original.check_writable(), Err(Error::ReadOnly)));
    assert!(!original.writable());
    assert_eq!(original.get(id)?.title, "shop.test");
    assert_eq!(
        login_elsewhere(std::slice::from_ref(&original), "ann", "A")?,
        None
    );
    let target = next.id();
    let all = [original, next];
    assert_eq!(all.iter().filter(|v| v.writable()).count(), 1);
    assert!(matches!(check_login(&all, SITE, "ann", "B")?,
        LoginMatch::Update { vault, .. } if vault == target));
    Ok(())
}

#[test]
fn automatic_site_rules_match_without_duplicates_or_query_capture() -> Result<()> {
    let (_dir, mut v) = vault()?;
    let login =
        new_login("https://a.test", "ann", "A", None, UrlRule::Host).ok_or(Error::Format)?;
    let id = login.id;
    v.put(login)?;
    for (rule, page, valid) in [
        (UrlRule::Exact, SITE, true),
        (UrlRule::Exact, "https://www.shop.test/", true),
        (UrlRule::Exact, "https://www.shop.test/login?q=test", false),
        (UrlRule::Regex, "https://other.test/", false),
        (UrlRule::Never, "https://other.test/", false),
        (UrlRule::Host, "https://other.test/login?q=test", true),
    ] {
        v.set_default_url_rule(rule)?;
        let before = v.current_revision(id)?.hlc;
        let saved = new_login(page, "ann", "A", None, rule);
        if valid {
            assert!(v.add_login_site(id, page)?);
            assert_eq!(v.rank(page).len(), 1);
            let added = v.current_revision(id)?.hlc;
            assert!(!v.confirm_login_site(id, page, "ann", "A")?);
            assert_eq!(v.current_revision(id)?.hlc, added);
            let ItemKind::Login(saved) = saved.ok_or(Error::Format)?.kind else {
                return Err(Error::Format);
            };
            assert!(rs_pass_autofill::match_url(page, &saved.urls[0]).is_some());
            assert!(!saved.urls[0].url.contains('?'));
        } else {
            assert!(v.add_login_site(id, page).is_err());
            assert!(v.confirm_login_site(id, page, "ann", "A").is_err());
            assert_eq!(v.current_revision(id)?.hlc, before);
            assert_eq!(saved.is_some(), rule == UrlRule::Never);
        }
    }
    Ok(())
}

#[test]
fn confirmation_rechecks_a_second_writer_without_losing_notes_or_history() -> Result<()> {
    use std::sync::Barrier;
    for edit in ["note", "B", "C", "username", "url", "trash"] {
        let (dir, mut first) = vault()?;
        let login = new_login(SITE, "ann", "A", None, UrlRule::Host).ok_or(Error::Format)?;
        let id = login.id;
        first.put(login)?;
        let mut second = Vault::unlock_with_key(&dir.path().join("v.rspass"), first.kek())?;
        let target = first.id();
        let barrier = Barrier::new(2);
        let token = std::thread::scope(|scope| -> Result<_> {
            let writer = scope.spawn(|| -> Result<()> {
                barrier.wait();
                if edit == "trash" {
                    return second.trash(id);
                }
                let mut item = second.get(id)?;
                let ItemKind::Login(l) = &mut item.kind else {
                    return Err(Error::Format);
                };
                match edit {
                    "username" => l.username = Some("other".into()),
                    "url" => l.urls[0].url = "https://other.test".into(),
                    "note" => item.notes = Some(SecretText::from("parallel".to_owned())),
                    _ => l.password = Some(SecretText::from(edit.to_owned())),
                }
                second.put(item)
            });
            let reviewed = Vault::review_login(std::slice::from_ref(&first), SITE, "ann", "B");
            barrier.wait();
            writer.join().expect("writer")?;
            reviewed?.1.ok_or(Error::Format)
        })?;
        let before = second.current_revision(id)?.hlc;
        let result = Vault::save_submitted_login(
            std::slice::from_mut(&mut first),
            target,
            SITE,
            "ann",
            "B",
            None,
            Some((id, &token)),
        );
        match edit {
            "note" => {
                assert_eq!(result?, (id, true));
            }
            "B" => {
                assert_eq!(result?, (id, false));
            }
            _ => assert!(result.is_err()),
        }
        let current = second.current_revision(id)?;
        if edit == "note" {
            assert_eq!(
                current.item.notes.as_ref().map(SecretText::expose),
                Some("parallel")
            );
            add_site_after_note(&mut first, &mut second, &current)?;
        } else {
            assert_eq!(current.hlc, before);
            assert!(
                first
                    .add_login_site_at(id, "https://additional.test", &token, |_| Ok(()))
                    .is_err()
            );
            assert!(
                first
                    .confirm_login_site_at(id, "https://additional.test", "ann", "A", &token)
                    .is_err()
            );
            assert_eq!(second.current_revision(id)?.hlc, before);
        }
        let ItemKind::Login(l) = current.item.kind else {
            return Err(Error::Format);
        };
        assert_eq!(
            l.password_history.len(),
            usize::from(matches!(edit, "B" | "C" | "note"))
        );
        assert_eq!(current.item.deleted_at.is_some(), edit == "trash");
        assert!(l.password.is_some_and(|p| p.expose()
            == match edit {
                "B" | "note" => "B",
                "C" => "C",
                _ => "A",
            }));
    }
    Ok(())
}

fn add_site_after_note(
    first: &mut Vault,
    second: &mut Vault,
    current: &rs_pass_vault::Revision,
) -> Result<()> {
    let id = current.item.id;
    let rev = Vault::login_revision(current);
    second.edit_current(id, |item, _, _| {
        item.notes = Some(SecretText::from("second edit".to_owned()));
        Ok(Some(()))
    })?;
    let site = "https://additional.test";
    assert!(first.confirm_login_site_at(id, site, "ann", "B", &rev)?);
    let added = second.current_revision(id)?;
    let rev = Vault::login_revision(&added);
    assert_eq!(
        added.item.notes.as_ref().map(SecretText::expose),
        Some("second edit")
    );
    assert!(!first.add_login_site_at(id, site, &rev, |_| Ok(()))?.1);
    assert_eq!(second.current_revision(id)?.hlc, added.hlc);
    Ok(())
}
