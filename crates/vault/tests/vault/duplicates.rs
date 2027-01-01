//! Content-identical items: import duplicates of any type, duplicate groups and their merge.

use rs_pass_model::{
    Address, Card, Identity, Item, ItemId, ItemKind, Login, Note, Passkey, SecretBytes, SecretText,
    Timestamp,
};
use rs_pass_vault::{DuplicateReason, Error, Result, Scope, Vault};
use secrecy::SecretString;

fn vault() -> Result<(tempfile::TempDir, Vault)> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let (vault, _) =
        Vault::create_for_tests(&dir.path().join("v.rspass"), &SecretString::from("pw"))?;
    Ok((dir, vault))
}

fn secret(s: &str) -> SecretText {
    SecretText::from(s.to_owned())
}

fn item(title: &str, kind: ItemKind) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id: rs_pass_model::VaultId::new_random(),
        title: title.into(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(1),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind,
    }
}

fn note(title: &str, body: &str) -> Item {
    item(title, ItemKind::Note(Note { body: secret(body) }))
}

fn identity() -> Item {
    item(
        "billing georgia",
        ItemKind::Identity(Box::new(Identity {
            first_name: Some("Nino".into()),
            address: Some(Address {
                city: Some("Tbilisi".into()),
                ..Address::default()
            }),
            ..Identity::default()
        })),
    )
}

/// A login without website or username: only the content rule finds its copies.
fn bare_login(password: &str, passkeys: Vec<Passkey>) -> Item {
    item(
        "router",
        ItemKind::Login(Login {
            password: Some(secret(password)),
            passkeys,
            ..Login::default()
        }),
    )
}

fn card(cvv: &str) -> Item {
    item(
        "Visa",
        ItemKind::Card(Card {
            number: Some(secret("4111111111111111")),
            cvv: Some(secret(cvv)),
            ..Card::default()
        }),
    )
}

fn passkey(credential: u8) -> Passkey {
    Passkey {
        rp_id: "router.test".into(),
        user_handle: vec![credential],
        user_name: "admin".into(),
        user_display_name: None,
        credential_id: vec![credential; 16],
        private_key: SecretBytes::from(vec![credential; 32]),
        sign_count: 0,
        created: Timestamp(5),
        discoverable: true,
    }
}

fn put(v: &mut Vault, item: Item) -> Result<ItemId> {
    let id = item.id;
    v.put(item)?;
    Ok(id)
}

fn credentials(item: &Item) -> Vec<u8> {
    match &item.kind {
        ItemKind::Login(l) => l.passkeys.iter().map(|p| p.credential_id[0]).collect(),
        _ => Vec::new(),
    }
}

fn sorted(mut ids: Vec<ItemId>) -> Vec<ItemId> {
    ids.sort();
    ids
}

#[test]
fn import_skips_items_of_any_type_identical_to_the_vault_or_an_earlier_entry() -> Result<()> {
    let (_dir, mut v) = vault()?;
    let stored = put(&mut v, note("asdasd", "asdasd"))?;
    let mut tagged = note("asdasd", "asdasd");
    tagged.tags = vec!["imported".into()];
    tagged.favorite = true;
    let file = vec![
        tagged,                  // the vault's note: tags and favorite do not count
        note("asdasd", "other"), // another body: a new item
        identity(),              // new
        identity(),              // earlier in the file
        bare_login("pw", Vec::new()),
        bare_login("PW", Vec::new()), // another password: a new item
        card("123"),
        card("124"), // another CVV: a new item
    ];
    let preview = v.import_preview(&file)?;
    let dups: Vec<_> = preview
        .duplicates
        .iter()
        .map(|d| (d.index, d.existing, d.reason))
        .collect();
    assert_eq!(
        dups,
        [
            (0, Some(stored), DuplicateReason::Identical),
            (3, None, DuplicateReason::Identical),
        ]
    );
    let (report, skipped) = v.import_new(file)?;
    assert_eq!((report.added, skipped), (6, 2));
    assert_eq!(v.list(Scope::Active)?.len(), 7);
    assert_eq!(
        v.import_preview(&[identity(), card("124")])?
            .duplicates
            .len(),
        2
    );
    Ok(())
}

#[test]
fn identical_items_group_newest_first_and_a_differing_secret_splits_them() -> Result<()> {
    let (_dir, mut v) = vault()?;
    let notes = [
        put(&mut v, note("asdasd", "asdasd"))?,
        put(&mut v, note("asdasd", "asdasd"))?,
        put(&mut v, note("asdasd", "asdasd"))?,
    ];
    put(&mut v, note("asdasd", "asdasd!"))?;
    let mut favorite = identity();
    favorite.favorite = true;
    favorite.tags = vec!["home".into()];
    let identities = [put(&mut v, identity())?, put(&mut v, favorite)?];
    put(&mut v, bare_login("a", Vec::new()))?;
    put(&mut v, bare_login("b", Vec::new()))?;
    let trashed = put(&mut v, note("asdasd", "asdasd"))?;
    v.trash(trashed)?;

    let groups = v.duplicate_groups()?;
    let found: Vec<Vec<ItemId>> = groups.iter().map(|g| sorted(g.clone())).collect();
    assert_eq!(
        found,
        [sorted(notes.to_vec()), sorted(identities.to_vec())],
        "title order; trash, other bodies and other passwords left out"
    );
    for group in &groups {
        let modified: Vec<Timestamp> = group
            .iter()
            .map(|&id| v.get(id).map(|i| i.modified))
            .collect::<Result<_>>()?;
        assert!(modified.is_sorted_by(|a, b| a >= b), "newest first");
    }
    Ok(())
}

#[test]
fn merge_keeps_the_newest_with_everything_the_others_had_and_trashes_them() -> Result<()> {
    let (_dir, mut v) = vault()?;
    let mut a = bare_login("pw", vec![passkey(1)]);
    a.tags = vec!["work".into()];
    let mut b = bare_login("pw", vec![passkey(1), passkey(2)]);
    b.tags = vec!["home".into(), "work".into()];
    b.favorite = true;
    let ids = [
        put(&mut v, a)?,
        put(&mut v, b)?,
        put(&mut v, bare_login("pw", Vec::new()))?,
    ];
    let groups = v.duplicate_groups()?;
    let [group] = groups.as_slice() else {
        return Err(Error::Format);
    };
    let keeper = group[0];
    assert_eq!(sorted(group.clone()), sorted(ids.to_vec()));

    let trashed = v.merge_duplicates(&groups)?;
    assert_eq!(sorted(trashed.clone()), sorted(group[1..].to_vec()));
    let kept = v.get(keeper)?;
    let mut tags = kept.tags.clone();
    tags.sort();
    assert_eq!(tags, ["home", "work"]);
    assert!(kept.favorite);
    let mut held = credentials(&kept);
    held.sort_unstable();
    assert_eq!(held, [1, 2], "passkeys once each, by credential id");
    assert_eq!(v.list(Scope::Active)?.len(), 1);
    assert_eq!(v.duplicate_groups()?.len(), 0);

    assert_eq!(
        v.merge_duplicates(&groups)?.len(),
        0,
        "nothing left to merge"
    );
    for id in trashed {
        v.restore(id)?;
    }
    assert_eq!(v.list(Scope::Active)?.len(), 3, "restorable from trash");
    Ok(())
}

#[test]
fn merge_leaves_items_changed_since_the_listing() -> Result<()> {
    let (_dir, mut v) = vault()?;
    put(&mut v, note("asdasd", "asdasd"))?;
    put(&mut v, note("asdasd", "asdasd"))?;
    let groups = v.duplicate_groups()?;
    let [group] = groups.as_slice() else {
        return Err(Error::Format);
    };
    let mut changed = v.get(group[1])?;
    changed.kind = ItemKind::Note(Note {
        body: secret("edited"),
    });
    v.put(changed)?;
    // The edit made it the newest: it is kept, the other one differs from it.
    assert_eq!(v.merge_duplicates(&groups)?.len(), 0);
    assert_eq!(v.list(Scope::Active)?.len(), 2);
    assert!(matches!(
        v.merge_duplicates(&[vec![ItemId::new_random()]]),
        Err(Error::NotFound(_))
    ));
    Ok(())
}
