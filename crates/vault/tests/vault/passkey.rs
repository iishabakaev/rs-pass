//! Deleting a passkey from a login.

use rs_pass_model::{Item, ItemKind, Passkey, SecretBytes, Timestamp, UrlRule};
use rs_pass_vault::{Error, Result, Scope, Vault, new_login};
use secrecy::SecretString;

fn vault() -> Result<(tempfile::TempDir, Vault)> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let (vault, _) =
        Vault::create_for_tests(&dir.path().join("v.rspass"), &SecretString::from("pw"))?;
    Ok((dir, vault))
}

fn passkey(credential: u8) -> Passkey {
    Passkey {
        rp_id: "shop.test".into(),
        user_handle: vec![credential],
        user_name: "ann".into(),
        user_display_name: None,
        credential_id: vec![credential; 16],
        private_key: SecretBytes::from(vec![credential; 32]),
        sign_count: 0,
        created: Timestamp(5),
        discoverable: true,
    }
}

fn credentials(item: &Item) -> Vec<u8> {
    match &item.kind {
        ItemKind::Login(l) => l.passkeys.iter().map(|p| p.credential_id[0]).collect(),
        _ => Vec::new(),
    }
}

#[test]
fn deleting_a_passkey_is_an_edit_that_history_can_undo() -> Result<()> {
    let (_dir, mut v) = vault()?;
    let mut item =
        new_login("https://shop.test", "ann", "pw", None, UrlRule::Domain).ok_or(Error::Format)?;
    if let ItemKind::Login(l) = &mut item.kind {
        l.passkeys = vec![passkey(1), passkey(2)];
    }
    let id = item.id;
    v.put(item)?;

    v.remove_passkey(id, &[1; 16])?;
    assert_eq!(credentials(&v.get(id)?), [2]);
    let tier = v.tier(id).ok_or(Error::NotFound(id))?;
    assert_eq!(tier.passkeys.len(), 1, "gone from suggestions too");
    assert!(matches!(
        v.remove_passkey(id, &[1; 16]),
        Err(Error::NotFound(_))
    ));

    let history = v.history(id)?;
    assert_eq!(credentials(&history[0].item), [1, 2]);
    v.restore_revision(id, history[0].hlc)?;
    assert_eq!(credentials(&v.get(id)?), [1, 2]);
    Ok(())
}

#[test]
fn only_logins_hold_passkeys() -> Result<()> {
    let (_dir, mut v) = vault()?;
    let mut note =
        new_login("https://n.test", "n", "pw", None, UrlRule::Domain).ok_or(Error::Format)?;
    note.kind = ItemKind::Note(rs_pass_model::Note {
        body: rs_pass_model::SecretText::from(String::new()),
    });
    let id = note.id;
    v.put(note)?;
    assert!(matches!(
        v.remove_passkey(id, &[1; 16]),
        Err(Error::NotFound(_))
    ));
    assert_eq!(v.list(Scope::Active)?.len(), 1);
    Ok(())
}
