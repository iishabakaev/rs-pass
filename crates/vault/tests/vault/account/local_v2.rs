//! Operations on an older account must preserve independent vaults in the same directory.

use std::fs;

use rs_pass_vault::{LocalVaultV2, backup, before_restore};

use super::{Error, SecretString, Timestamp, Vault, note, vault_path_in};

#[test]
fn deleting_v1_preserves_v2_with_the_same_prefix() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let data = dir.path();
    let password = SecretString::from("synthetic");
    let (personal, _) = Vault::create_for_tests(&data.join("vault.rspass"), &password)?;
    let work = personal.create_vault(personal.kek(), data, "Work")?;
    let path = vault_path_in(data, work.id());
    let archive = before_restore(&path);
    backup(&path, &archive)?;
    let numbered = path.with_extension("rspass.pre-rekey.1");
    fs::copy(&archive, &numbered)?;
    let unrelated = path.with_extension("rspass.pre-rekey.2");
    fs::write(&unrelated, b"independent data")?;
    let foreign = path.with_extension("rspass.pre-rekey.3");
    backup(&data.join("vault.rspass"), &foreign)?;
    let other = path.with_extension("rspass.v2.rspass");
    let (mut local, kit) = LocalVaultV2::create_for_tests(&other, &password)?;
    let item = note(local.id(), "separate");
    let id = item.id;
    local.put(item)?;
    drop(local);
    let bytes = fs::read(&other)?;
    let overlapping = path.with_extension("rspass.pre-rekey");
    fs::copy(&other, &overlapping)?;

    work.delete_local(data, None)?;

    assert!(!path.try_exists()? && !archive.try_exists()? && !numbered.try_exists()?);
    assert_eq!(fs::read(unrelated)?, b"independent data");
    assert_eq!(Vault::peek_id(&foreign)?, personal.id());
    assert!(
        fs::read(overlapping)? == bytes,
        "V2 at a V1 archive name changed"
    );
    assert!(
        other.try_exists()?,
        "V1 deletion removed the separate V2 file"
    );
    assert!(fs::read(&other)? == bytes, "V1 deletion changed V2");
    let local = LocalVaultV2::unlock(&other, &password, &kit.secret_key, &kit.pin)?;
    assert_eq!(local.get(id)?.title, "separate");
    Ok(())
}

#[test]
fn resetting_v1_preserves_v2_with_the_same_prefix() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let data = dir.path();
    let password = SecretString::from("synthetic");
    let path = data.join("vault.rspass");
    let (_, kit) = Vault::create_for_tests(&path, &password)?;
    let other = data.join("vault.rspass.v2.rspass");
    let (_, original) = LocalVaultV2::create_for_tests(&other, &password)?;
    let bytes = fs::read(&other)?;
    let extra = data.join("vault.rspass.notes");
    fs::write(&extra, b"independent data")?;
    let archived = before_restore(&path);
    backup(&path, &archived)?;

    assert!(matches!(
        rs_pass_vault::set_aside(data, &other, Timestamp(41)),
        Err(Error::NewerFormat)
    ));
    assert!(!data.join("reset-41").try_exists()?);
    let moved = rs_pass_vault::set_aside(data, &path, Timestamp(42))?;
    let personal = Vault::unlock(&moved.join("vault.rspass"), &password, &kit.secret_key)?;
    assert_eq!(personal.id(), kit.vault_id);
    assert!(moved.join("vault.rspass.before-restore").try_exists()?);
    assert_eq!(fs::read(extra)?, b"independent data");
    assert!(other.try_exists()?, "V1 reset moved the separate V2 file");
    assert!(fs::read(&other)? == bytes, "V1 reset changed V2");
    LocalVaultV2::unlock(&other, &password, &original.secret_key, &original.pin)?;
    Ok(())
}

#[test]
#[cfg(unix)]
fn stale_v1_session_cannot_delete_a_replacement_vault() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let data = dir.path();
    let password = SecretString::from("synthetic");
    let (personal, _) = Vault::create_for_tests(&data.join("vault.rspass"), &password)?;
    let work = personal.create_vault(personal.kek(), data, "Work")?;
    let path = vault_path_in(data, work.id());
    let archive = before_restore(&path);
    backup(&path, &archive)?;
    fs::rename(&path, data.join("moved.rspass"))?;
    let (_, kit) = LocalVaultV2::create_for_tests(&path, &password)?;
    let bytes = fs::read(&path)?;

    assert!(matches!(
        work.delete_local(data, None),
        Err(Error::NewerFormat)
    ));
    assert!(archive.try_exists()?);
    assert!(
        fs::read(&path)? == bytes,
        "stale session changed the replacement"
    );
    LocalVaultV2::unlock(&path, &password, &kit.secret_key, &kit.pin)?;
    Ok(())
}
