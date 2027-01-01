use secrecy::SecretString;

use super::{bulk, create_in, get, list, move_to};
use crate::commands::tests::{PASSWORD, login, personal, session};
use crate::commands::{vault, vaults};
use crate::error::{CommandResult, ErrorCode};
use crate::item_view::ItemFilter;

#[test]
fn retry_from_work_after_personal_committed_uses_the_selected_copy() -> CommandResult<()> {
    for bulk_retry in [true, false] {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        let target = personal(&s).to_string();
        let work = vaults::add(&s, "Work")?.id;
        let id = create_in(&s, &login(None), Some(&work))?;
        let reader = s.with_vault_id(work.parse().unwrap(), |v| Ok(v.block_commit_for_tests()?))?;
        assert!(move_to(&s, &id, &target).is_err());
        drop(reader);

        let rows = list(&s, &ItemFilter::default())?;
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].vault_id, target);
        assert_eq!(rows[1].vault_id, work);
        assert!(rows.iter().all(|i| i.id == id));
        assert!(get(&s, &id).is_err(), "bare ID selected the first copy");
        assert_eq!(
            move_to(&s, &id, &target).unwrap_err().code,
            ErrorCode::NotFound
        );
        let source = format!("{work}:{id}");
        let dest = format!("{target}:{id}");
        assert_eq!(get(&s, &source)?.vault_id, work);
        assert_eq!(get(&s, &dest)?.vault_id, target);
        if bulk_retry {
            assert_eq!(
                bulk::move_many(&s, std::slice::from_ref(&source), &target)?,
                std::slice::from_ref(&id)
            );
        } else {
            assert_eq!(move_to(&s, &source, &target)?, id);
        }
        assert!(get(&s, &source).is_err());
        assert_eq!(get(&s, &id)?.vault_id, target);
        assert_eq!(list(&s, &ItemFilter::default())?.len(), 1);
    }
    Ok(())
}

#[test]
fn recreated_item_is_edited_without_touching_the_archive() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    let pw = SecretString::from(PASSWORD);
    vault::create(&s, &pw)?;
    let old = vaults::add(&s, "Work")?.id;
    let id = create_in(&s, &login(None), Some(&old))?;
    let new = vaults::recreate::recreate(&s, old.parse().unwrap(), &pw)?
        .vault
        .id;
    assert!(get(&s, &id).is_err(), "archive was selected");
    let active = format!("{new}:{id}");
    let archive = format!("{old}:{id}");
    let mut renamed = login(None);
    renamed.fields.remove("urls");
    renamed.title = "Work login".into();
    let shown = get(&s, &active)?;
    super::update_revision(&s, &active, &renamed, &shown.revision)?;
    let wrong = super::update_revision(&s, &active, &renamed, &get(&s, &archive)?.revision);
    assert_eq!(wrong.unwrap_err().code, ErrorCode::ItemChanged);
    bulk::batch(
        &s,
        std::slice::from_ref(&active),
        &rs_pass_vault::BatchOp::SetFavorite(true),
    )?;
    assert!(get(&s, &active)?.favorite);
    assert!(!get(&s, &archive)?.favorite);
    assert_eq!(get(&s, &active)?.title, "Work login");
    assert_eq!(get(&s, &archive)?.title, "GitHub");
    s.prefs.update(|p| p.favicons_enabled = true)?;
    let (icons, jobs) = crate::commands::favicons::icons(&s, &[id, active, archive])?;
    assert!(!icons[0].pending && !icons[1].pending && icons[2].pending);
    assert_eq!(jobs.len(), 1, "only the archive still has a website");
    Ok(())
}

#[test]
fn favorite_preserves_a_new_site_and_synced_notes_and_a_stale_form_conflicts() -> CommandResult<()>
{
    use crate::item_view::{FieldValue, parse_id};
    let dir = tempfile::tempdir().expect("tempdir");
    let folder = tempfile::tempdir().expect("sync folder");
    let s = session(&dir);
    let pw = SecretString::from(PASSWORD);
    vault::create(&s, &pw)?;
    let id = parse_id(&super::create(&s, &login(None))?)?;
    let vault = personal(&s);
    let key = super::qualified(vault, id);
    let shown = get(&s, &key)?;
    s.with_vault_id(vault, |v| {
        assert!(v.add_login_site(id, "https://added.example/path")?);
        v.sync_attach(folder.path())?;
        assert!(v.sync_now()?.errors.is_empty());
        Ok(())
    })?;
    let fixture_key = s.key_store.load(vault)?.expect("test key");
    let mut peer =
        rs_pass_vault::Vault::join(folder.path(), &dir.path().join("peer"), &pw, &fixture_key)?;
    let mut latest = peer.get(id)?;
    latest.notes = Some(rs_pass_model::SecretText::from("From sync".to_owned()));
    peer.put(latest)?;
    assert!(peer.sync_now()?.errors.is_empty());
    s.with_vault_id(vault, |v| {
        assert!(v.sync_now()?.errors.is_empty());
        Ok(())
    })?;
    bulk::batch(
        &s,
        std::slice::from_ref(&key),
        &rs_pass_vault::BatchOp::SetFavorite(true),
    )?;
    let stale = super::update_revision(&s, &key, &login(None), &shown.revision);
    assert_eq!(stale.unwrap_err().code, ErrorCode::ItemChanged);
    let after = get(&s, &key)?;
    assert!(after.favorite);
    assert_eq!(after.notes, "From sync");
    assert!(
        matches!(&after.fields["urls"], FieldValue::List(urls) if urls.len() == 2 && urls[1] == "https://added.example")
    );
    Ok(())
}
