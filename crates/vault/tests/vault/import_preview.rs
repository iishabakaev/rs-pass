//! Import preview and duplicate-free import; health dismissals stored on items.

use rs_pass_model::{Finding, Item, ItemKind, ItemType, Passkey, SecretBytes, Timestamp, UrlRule};
use rs_pass_vault::{Error, Result, Vault, new_login};
use secrecy::SecretString;

fn vault() -> Result<(tempfile::TempDir, Vault)> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let (vault, _) =
        Vault::create_for_tests(&dir.path().join("v.rspass"), &SecretString::from("pw"))?;
    Ok((dir, vault))
}

fn login(url: &str, user: &str) -> Result<rs_pass_model::Item> {
    new_login(url, user, "pw", None, UrlRule::Domain).ok_or(Error::Format)
}

#[test]
fn preview_counts_and_finds_duplicates_then_import_new_skips_them() -> Result<()> {
    let (_dir, mut v) = vault()?;
    let stored = login("https://www.shop.test/login", "Ann")?;
    let stored_id = stored.id;
    v.put(stored)?;
    let mut note = login("https://x.test", "x")?;
    note.kind = ItemKind::Note(rs_pass_model::Note {
        body: rs_pass_model::SecretText::from(String::new()),
    });
    let file = vec![
        login("https://shop.test", " ann ")?, // in the vault
        login("https://mail.test", "bob")?,
        login("https://www.mail.test/inbox", "BOB")?, // earlier in the file
        login("https://mail.test", "")?,              // no username: never a duplicate
        note,
    ];
    let preview = v.import_preview(&file)?;
    assert_eq!(preview.total, 5);
    assert_eq!(preview.by_type, [(ItemType::Login, 4), (ItemType::Note, 1)]);
    let dups: Vec<_> = preview
        .duplicates
        .iter()
        .map(|d| (d.index, d.existing))
        .collect();
    assert_eq!(dups, [(0, Some(stored_id)), (2, None)]);

    let (report, skipped) = v.import_new(file)?;
    assert_eq!((report.added, skipped), (3, 2));
    Ok(())
}

fn passkey(credential: u8, sign_count: u32) -> Passkey {
    Passkey {
        rp_id: "shop.test".into(),
        user_handle: vec![credential],
        user_name: "ann".into(),
        user_display_name: None,
        credential_id: vec![credential; 16],
        private_key: SecretBytes::from(vec![credential; 32]),
        sign_count,
        created: Timestamp(5),
        discoverable: true,
    }
}

fn with_passkeys(mut item: Item, passkeys: Vec<Passkey>) -> Item {
    if let ItemKind::Login(l) = &mut item.kind {
        l.passkeys = passkeys;
    }
    item
}

fn credentials(item: &Item) -> Vec<(u8, u32)> {
    match &item.kind {
        ItemKind::Login(l) => l
            .passkeys
            .iter()
            .map(|p| (p.credential_id[0], p.sign_count))
            .collect(),
        _ => Vec::new(),
    }
}

#[test]
fn skipped_duplicates_bring_their_new_passkeys_to_the_login_they_duplicate() -> Result<()> {
    let (_dir, mut v) = vault()?;
    let stored = login("https://shop.test", "ann")?;
    let stored_id = stored.id;
    v.put(stored)?;
    v.put(with_passkeys(
        login("https://other.test", "ann")?,
        vec![passkey(7, 0)],
    ))?;
    let mut trashed = with_passkeys(login("https://shop.test", "ann")?, vec![passkey(4, 0)]);
    trashed.deleted_at = Some(Timestamp(9));
    let file = vec![
        // 7 is on another login of the vault already.
        with_passkeys(
            login("https://www.shop.test", "Ann")?,
            vec![passkey(1, 5), passkey(7, 0)],
        ),
        with_passkeys(login("https://mail.test", "ann")?, vec![passkey(2, 0)]),
        // Duplicate of the line above; 2 comes with it already.
        with_passkeys(
            login("https://mail.test", "ann")?,
            vec![passkey(3, 0), passkey(2, 0)],
        ),
        trashed,
    ];
    let preview = v.import_preview(&file)?;
    let dups: Vec<_> = preview
        .duplicates
        .iter()
        .map(|d| (d.index, d.existing, d.passkeys))
        .collect();
    assert_eq!(
        dups,
        [
            (0, Some(stored_id), 1),
            (2, None, 1),
            (3, Some(stored_id), 0)
        ]
    );

    let (report, skipped) = v.import_new(file)?;
    assert_eq!((report.added, report.passkeys_added, skipped), (1, 2, 3));
    let merged = v.get(stored_id)?;
    assert_eq!(credentials(&merged), [(1, 5)], "the counter comes along");
    let ItemKind::Login(l) = &merged.kind else {
        return Err(Error::Format);
    };
    assert_eq!(l.passkeys[0].private_key.expose(), [1; 32]);
    let history = v.history(stored_id)?;
    assert_eq!(history.len(), 1, "an edit: the version before is kept");
    assert_eq!(credentials(&history[0].item), []);
    let mail = v
        .list(rs_pass_vault::Scope::Active)?
        .into_iter()
        .find(|t| t.title == "mail.test")
        .ok_or(Error::Format)?;
    assert_eq!(credentials(&v.get(mail.id)?), [(2, 0), (3, 0)]);
    Ok(())
}

#[test]
fn dismissals_are_stored_on_the_item() -> Result<()> {
    let (_dir, mut v) = vault()?;
    let item = login("http://intranet.test", "ann")?;
    let id = item.id;
    v.put(item)?;
    v.dismiss_finding(id, Finding::InsecureUrl)?;
    v.dismiss_finding(id, Finding::InsecureUrl)?; // replaces, does not stack
    let ItemKind::Login(l) = v.get(id)?.kind else {
        return Err(Error::Format);
    };
    assert_eq!(l.dismissed.len(), 1);
    let items = [v.get(id)?];
    let report = rs_pass_health::analyze(
        &items,
        &rs_pass_health::Options::new(rs_pass_model::Timestamp(0)),
    )
    .map_err(|e| Error::KeyStore(e.to_string()))?;
    assert_eq!(report.insecure_urls.len(), 0);
    v.restore_finding(id, Finding::InsecureUrl)?;
    let report = rs_pass_health::analyze(
        &[v.get(id)?],
        &rs_pass_health::Options::new(rs_pass_model::Timestamp(0)),
    )
    .map_err(|e| Error::KeyStore(e.to_string()))?;
    assert_eq!(report.insecure_urls, [id]);
    let mut note = login("https://n.test", "n")?;
    note.kind = ItemKind::Note(rs_pass_model::Note {
        body: rs_pass_model::SecretText::from(String::new()),
    });
    let note_id = note.id;
    v.put(note)?;
    assert!(matches!(
        v.dismiss_finding(note_id, Finding::Weak),
        Err(Error::NotFound(_))
    ));
    Ok(())
}

#[test]
fn stale_import_rechecks_login_identity_and_credential_owners() -> Result<()> {
    use rs_pass_vault::Scope;

    for change in [
        "username",
        "site",
        "trash",
        "credential",
        "trashed credential",
    ] {
        let (dir, mut stale) = vault()?;
        let path = dir.path().join("v.rspass");
        let stored = login("https://shop.test", "ann")?;
        let id = stored.id;
        stale.put(stored.clone())?;
        let incoming = with_passkeys(stored, vec![passkey(1, 0)]);
        let preview = stale.import_preview(std::slice::from_ref(&incoming))?;
        assert_eq!(preview.duplicates[0].passkeys, 1);
        let mut writer = Vault::unlock_with_key(&path, stale.kek())?;
        match change {
            "trash" => writer.trash(id)?,
            "credential" | "trashed credential" => {
                let other = with_passkeys(login("https://other.test", "bob")?, vec![passkey(1, 0)]);
                let other_id = other.id;
                writer.put(other)?;
                if change == "trashed credential" {
                    writer.trash(other_id)?;
                }
            }
            _ => {
                let mut changed = match change {
                    "username" => login("https://shop.test", "bob")?,
                    _ => login("https://other.test", "ann")?,
                };
                changed.id = id;
                writer.put(changed)?;
            }
        }
        let updated = stale.import_preview(std::slice::from_ref(&incoming))?;
        assert!(updated.duplicates.iter().all(|d| d.passkeys == 0));
        let (report, skipped) = stale.import_new(vec![incoming])?;
        assert_eq!(updated.duplicates.len(), skipped);
        let reopened = Vault::unlock_with_key(&path, stale.kek())?;
        assert!(credentials(&reopened.get(id)?).is_empty(), "{change}");
        let owners: Vec<_> = reopened
            .list(Scope::All)?
            .into_iter()
            .filter(|t| !t.passkeys.is_empty())
            .collect();
        assert_eq!(owners.len(), 1);
        assert_eq!(credentials(&reopened.get(owners[0].id)?), [(1, 0)]);
        assert_eq!(report.passkeys_added, 0);
        if change.ends_with("credential") {
            assert_eq!((report.added, skipped), (0, 1));
            assert_eq!(
                owners[0].deleted_at.is_some(),
                change == "trashed credential"
            );
        } else {
            assert_eq!((report.added, skipped), (1, 0));
            assert_eq!(owners[0].username.as_deref(), Some("ann"));
            assert_eq!(owners[0].title, "shop.test");
            assert!(owners[0].deleted_at.is_none());
        }
    }
    Ok(())
}

#[test]
fn stale_export_tracks_add_trash_restore_and_purge_in_title_order() -> Result<()> {
    use rs_pass_vault::Scope;

    let (dir, mut stale) = vault()?;
    let old = with_passkeys(login("https://old.test", "ann")?, vec![passkey(1, 0)]);
    let restored = with_passkeys(login("https://a.test", "ann")?, vec![passkey(2, 0)]);
    let new = with_passkeys(login("https://z.test", "ann")?, vec![passkey(3, 0)]);
    let ids = [old.id, restored.id, new.id];
    stale.put(old)?;
    stale.put(restored)?;
    stale.trash(ids[1])?;
    let mut writer = Vault::unlock_with_key(&dir.path().join("v.rspass"), stale.kek())?;
    writer.put(new)?;
    writer.trash(ids[0])?;
    writer.restore(ids[1])?;
    let export = || {
        stale
            .export()
            .map(|r| r.map(|item| item.id))
            .collect::<Result<Vec<_>>>()
    };
    assert_eq!(export()?, ids[1..]);
    assert_eq!(stale.active_passkey_items(Some(ids[0]))?.len(), 0);
    let selected = stale.active_passkey_items(Some(ids[2]))?;
    assert_eq!(selected.len(), 1);
    assert_eq!(credentials(&selected[0]), [(3, 0)]);
    assert_eq!(stale.items(Scope::Trash)?[0].id, ids[0]);
    writer.purge(ids[0])?;
    assert_eq!(export()?, ids[1..]);
    assert_eq!(stale.items(Scope::All)?.len(), 2);
    Ok(())
}
