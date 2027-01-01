use std::fs;

use rs_pass_model::{ItemKind, UrlRule};
use secrecy::ExposeSecret;

use super::*;
use crate::{Vault, new_login};

type Test = Result<(), Box<dyn std::error::Error>>;

#[test]
fn legacy_creation_cannot_claim_a_pending_v2_delivery() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("reserved");
    let password = SecretString::from("synthetic");
    let (vault, kit) = LocalVaultV2::create_with_kit_delivery_for_tests(&path, &password, |kit| {
        assert!(LocalVaultV2::unlock(&path, &password, &kit.secret_key, &kit.pin).is_err());
        assert!(matches!(
            Vault::create_for_tests(&path, &password),
            Err(Error::Exists(_))
        ));
        Ok(())
    })?;
    assert_eq!(vault.id(), kit.vault_id);
    Ok(())
}

#[test]
fn interrupted_publication_and_pending_metadata_block_access_to_valid_packets() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vault");
    let password = SecretString::from("synthetic");
    let (vault, kit) = LocalVaultV2::create_for_tests(&path, &password)?;
    let marker = dir.path().join("vault-creating");
    fs::create_dir(&marker)?;
    let stage = marker.join("stage-creating");
    fs::copy(&path, &stage)?;
    let open = |p: &Path| LocalVaultV2::unlock(p, &password, &kit.secret_key, &kit.pin);
    assert!(open(&stage).is_err());
    assert!(open(&path).is_err());
    assert!(vault.list(Scope::All).is_err());
    fs::rename(marker, dir.path().join("aside"))?;
    assert_eq!(vault.list(Scope::All)?, Vec::new());

    let db = rusqlite::Connection::open(&path)?;
    db.execute("INSERT INTO meta VALUES('pending',1)", [])?;
    assert!(open(&path).is_err());
    assert!(vault.list(Scope::All).is_err());
    Ok(())
}

#[test]
fn stale_writer_keeps_the_concurrent_version_and_refuses_a_rewound_file() -> Test {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("vault");
    let password = SecretString::from("synthetic");
    let (mut first, kit) = LocalVaultV2::create_for_tests(&path, &password)?;
    let mut login =
        new_login("https://example.test", "", "", None, UrlRule::Exact).ok_or(Error::Format)?;
    let ItemKind::Login(fields) = &mut login.kind else {
        return Err(Error::Format.into());
    };
    fields.hide_while_locked = true;
    login.attachments.add_bytes("ticket", &[7; 20])?;
    login.title = "Original".into();
    let id = login.id;
    first.put(login)?;
    let backup = dir.path().join("old");
    fs::copy(&path, &backup)?;
    let reopen = || LocalVaultV2::unlock(&path, &password, &kit.secret_key, &kit.pin);
    let mut second = reopen()?;
    let mut stale = first.get(id)?;
    let mut current = second.get(id)?;
    current.title = "Concurrent".into();
    second.put(current)?;
    stale.title = "Latest".into();
    first.put(stale)?;
    assert_eq!(second.get(id)?.title, "Latest");
    let history = reopen()?.history(id)?;
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].item.title, "Concurrent");
    assert_eq!(history[1].item.title, "Original");
    assert!(history[0].hlc > history[1].hlc);
    assert!(
        history[0]
            .item
            .attachments
            .get("ticket")
            .is_some_and(|s| s.expose() == [7; 20])
    );

    fs::rename(&path, dir.path().join("latest"))?;
    fs::rename(&backup, &path)?;
    assert!(matches!(first.get(id), Err(Error::Rollback { .. })));
    assert!(matches!(
        second.put(history[0].item.clone()),
        Err(Error::Rollback { .. })
    ));
    // A pin identifies a lineage. A new process cannot distinguish this backup.
    assert_eq!(reopen()?.get(id)?.title, "Original");
    Ok(())
}

#[test]
fn kit_path_cannot_inject_a_second_pin_or_secret_key() -> Result<()> {
    let kit = EmergencyKitV2 {
        secret_key: SecretKey::generate()?,
        pin: RootPinV2([0; 32]),
        vault_id: VaultId::new_random(),
        vault_path: "name\nRoot Pin: forged\r\nSecret Key: forged\u{1b}".into(),
        created: crate::session::now(),
    };
    let text = kit.to_text();
    let lines = text.expose_secret().lines();
    for field in ["Root Pin:", "Secret Key:"] {
        assert_eq!(lines.clone().filter(|l| l.starts_with(field)).count(), 1);
    }
    assert!(!text.expose_secret().contains('\u{1b}'));
    let mut noncanonical = kit.pin.to_text();
    noncanonical.pop();
    noncanonical.push('B');
    assert!(RootPinV2::parse(&noncanonical).is_err());
    Ok(())
}
