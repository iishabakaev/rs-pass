//! Account rekey (`docs/tech/sharing.md` § Rekey): new Secret Key, devices with the old keys
//! open nothing new.

use std::path::{Path, PathBuf};

use rs_pass_model::{Item, ItemId, ItemKind, Note, SecretText, Timestamp, VaultId};
use rs_pass_vault::{Error, Result, Role, Scope, Vault, rekey_account};
use secrecy::SecretString;

fn io(e: impl std::fmt::Display) -> Error {
    Error::KeyStore(e.to_string())
}

fn note(vault: VaultId, title: &str) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id: vault,
        title: title.into(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(1),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind: ItemKind::Note(Note {
            body: SecretText::from(title.to_owned()),
        }),
    }
}

fn titles(v: &Vault) -> Result<Vec<String>> {
    let mut t: Vec<_> = v.list(Scope::All)?.into_iter().map(|i| i.title).collect();
    t.sort();
    Ok(t)
}

fn current(vault: &Vault) -> Result<rs_pass_model::DeviceId> {
    let me = vault.devices()?.into_iter().find(|d| d.current);
    me.map(|d| d.id).ok_or(Error::Format)
}

fn pw() -> SecretString {
    SecretString::from("correct horse")
}

/// Device A creates and attaches, device B joins.
fn two_devices(root: &Path) -> Result<(PathBuf, Vault, Vault, PathBuf, rs_pass_crypto::SecretKey)> {
    let folder = root.join("shared");
    std::fs::create_dir_all(&folder).map_err(io)?;
    let a_path = root.join("a.rspass");
    let (mut a, kit) = Vault::create_for_tests(&a_path, &pw())?;
    a.put(note(a.id(), "before rekey"))?;
    a.sync_attach(&folder)?;
    a.sync_now()?;
    let b = Vault::join(&folder, &root.join("b.rspass"), &pw(), &kit.secret_key)?;
    a.sync_now()?;
    Ok((a_path, a, b, folder, kit.secret_key))
}

#[test]
fn revoked_unlocked_device_opens_nothing_after_rekey() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (a_path, mut a, mut b, folder, old_key) = two_devices(root.path())?;
    a.revoke_device(current(&b)?)?;
    a.sync_now()?;
    drop(a);

    let kit = rekey_account(std::slice::from_ref(&a_path), &pw(), &old_key)?.kit;
    assert!(matches!(
        Vault::unlock(&a_path, &pw(), &old_key),
        Err(Error::Unlock)
    ));
    let mut a = Vault::unlock(&a_path, &pw(), &kit.secret_key)?;
    assert_eq!(titles(&a)?, ["before rekey"]);
    a.sync_now()?;
    a.put(note(a.id(), "after rekey"))?;
    a.sync_now()?;

    // The revoked device still holds the old keyset: it can neither sync nor re-join.
    assert!(b.sync_now().is_err());
    assert!(!titles(&b)?.contains(&"after rekey".to_owned()));
    let rejoin = Vault::join(&folder, &root.path().join("b2.rspass"), &pw(), &old_key);
    assert!(matches!(rejoin, Err(Error::Unlock)));

    // A new device with the new Secret Key sees everything.
    let c = Vault::join(
        &folder,
        &root.path().join("c.rspass"),
        &pw(),
        &kit.secret_key,
    )?;
    assert_eq!(titles(&c)?, ["after rekey", "before rekey"]);
    Ok(())
}

#[test]
fn other_own_device_is_told_to_rejoin() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (a_path, a, mut b, folder, old_key) = two_devices(root.path())?;
    drop(a);
    let kit = rekey_account(std::slice::from_ref(&a_path), &pw(), &old_key)?.kit;
    Vault::unlock(&a_path, &pw(), &kit.secret_key)?.sync_now()?;
    assert!(matches!(b.sync_now(), Err(Error::Rekeyed)));
    let again = Vault::join(
        &folder,
        &root.path().join("b2.rspass"),
        &pw(),
        &kit.secret_key,
    )?;
    assert_eq!(titles(&again)?, ["before rekey"]);
    Ok(())
}

#[test]
fn second_device_cannot_rekey_after_the_first_did() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (a_path, a, b, _folder, old_key) = two_devices(root.path())?;
    drop((a, b));
    let kit = rekey_account(std::slice::from_ref(&a_path), &pw(), &old_key)?.kit;
    Vault::unlock(&a_path, &pw(), &kit.secret_key)?.sync_now()?;
    // B has not synced since: its rekey syncs first, sees A's succession and stops.
    let b_path = root.path().join("b.rspass");
    let refused = rekey_account(std::slice::from_ref(&b_path), &pw(), &old_key);
    assert!(matches!(refused, Err(Error::Rekeyed)));
    assert!(
        Vault::unlock(&b_path, &pw(), &old_key).is_ok(),
        "B unchanged"
    );
    Ok(())
}

#[test]
fn rekey_covers_every_vault_of_the_account_and_shared_members_follow() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (alice_dir, bob_dir) = (root.path().join("alice"), root.path().join("bob"));
    for d in [&alice_dir, &bob_dir] {
        std::fs::create_dir_all(d).map_err(io)?;
    }
    let folder = root.path().join("family");
    std::fs::create_dir_all(&folder).map_err(io)?;
    let a_path = alice_dir.join("vault.rspass");
    let (alice, alice_kit) = Vault::create_for_tests(&a_path, &pw())?;
    let alice_kek = Vault::unlock_key(&a_path, &pw(), &alice_kit.secret_key)?;
    let b_path = bob_dir.join("vault.rspass");
    let (bob, bob_kit) = Vault::create_for_tests(&b_path, &pw())?;
    let bob_kek = Vault::unlock_key(&b_path, &pw(), &bob_kit.secret_key)?;

    let mut family = alice.create_vault(&alice_kek, &alice_dir, "Family")?;
    let family_path = rs_pass_vault::vault_path_in(&alice_dir, family.id());
    family.sync_attach(&folder)?;
    family.share(bob.member_key(), Role::Editor)?;
    family.sync_now()?;
    let bobs_path = bob_dir.join("family.rspass");
    let mut bobs = bob.join_shared(&bob_kek, &folder, &bobs_path)?;

    // Bob rekeys both his vaults.
    drop((bob, bobs));
    let bob_new = rekey_account(
        &[b_path.clone(), bobs_path.clone()],
        &pw(),
        &bob_kit.secret_key,
    )?
    .kit;
    bobs = Vault::unlock(&bobs_path, &pw(), &bob_new.secret_key)?;
    Vault::unlock(&b_path, &pw(), &bob_new.secret_key)?;
    bobs.sync_now()?;
    family.sync_now()?; // the creator rotates to Bob's new key
    family.put(note(family.id(), "after bob rekey"))?;
    family.sync_now()?;
    bobs.sync_now()?;
    assert_eq!(titles(&bobs)?, ["after bob rekey"]);
    bobs.put(note(bobs.id(), "from new bob"))?;
    bobs.sync_now()?;
    family.sync_now()?;
    assert!(titles(&family)?.contains(&"from new bob".to_owned()));
    drop(family);
    assert!(Vault::unlock(&family_path, &pw(), &alice_kit.secret_key).is_ok());
    Ok(())
}
