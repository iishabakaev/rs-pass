use super::*;

#[test]
fn mixed_folder_and_server_keep_forwarding_after_an_acknowledged_reclaim() -> Result<()> {
    let (setup, mut bridge, mut remote) = Setup::two_devices()?;
    let folder = setup.path("reclaimed-folder");
    std::fs::create_dir(&folder).map_err(io)?;
    bridge.sync_attach(&folder)?;
    bridge.sync_now()?;
    let mut local = Vault::join(
        &folder,
        &setup.path("nearby"),
        &setup.password,
        &setup.secret_key,
    )?;
    let mut item = login(bridge.id(), "Reclaimed", "secret");
    let id = item.id;
    for revision in 0..18 {
        item.title = format!("Reclaimed {revision}");
        bridge.put(item.clone())?;
    }
    bridge.compact_sync()?;
    assert!(bridge.reclaim_sync().is_err());
    for _ in 0..3 {
        remote.sync_now()?;
        local.sync_now()?;
        bridge.sync_now()?;
    }
    assert!(bridge.reclaim_sync()?);

    let mut changed = remote.get(id)?;
    changed.title = "server edit after pruning".into();
    remote.put(changed)?;
    remote.sync_now()?;
    let report = bridge.sync_now()?;
    assert!(
        report.errors.is_empty() && report.transport_errors.is_empty(),
        "{report:?}"
    );
    local.sync_now()?;
    assert_eq!(local.get(id)?.title, "server edit after pruning");
    Ok(())
}

#[test]
fn relay_reclaims_quota_and_fresh_join_uses_retained_policy_after_rotation() -> Result<()> {
    let (setup, mut owner, mut peer) = Setup::two_devices()?;
    let mut item = login(owner.id(), "Encrypted note", "secret");
    let id = item.id;
    for revision in 0..20 {
        item.title = format!("Encrypted note {revision}");
        owner.put(item.clone())?;
    }
    owner.compact_sync()?;
    assert!(owner.reclaim_sync().is_err());
    peer.sync_now()?;
    peer.sync_now()?;
    let usage = |vault: &Vault| -> Result<u64> {
        Ok(vault
            .sync_server_transport()?
            .ok_or(Error::NotAttached)?
            .usage()?
            .ok_or(Error::Format)?
            .stored_bytes)
    };
    let before = usage(&owner)?;
    assert!(owner.reclaim_sync()?);
    assert!(usage(&owner)? < before);
    item.title = "Authenticated tail after reclamation".into();
    owner.put(item)?;
    owner.sync_now()?;
    owner.revoke_device(current(&peer)?)?;
    let fresh = setup.join("after-revocation.rspass", owner.id())?;
    assert_eq!(fresh.get(id)?.title, "Authenticated tail after reclamation");
    Ok(())
}

#[test]
fn adding_a_relay_seeds_an_empty_replica_from_a_reclaimed_folder() -> Result<()> {
    let dir = tempfile::tempdir().map_err(io)?;
    let server = match std::env::var("RS_PASS_RETENTION_TEST_POSTGRES") {
        Ok(database_url) => TestServer::start_url(database_url, "127.0.0.1:0")?,
        Err(_) => TestServer::start(&dir.path().join("new-server.sqlite"))?,
    };
    let folder = dir.path().join("sync-root");
    std::fs::create_dir(&folder).map_err(io)?;
    let password = SecretString::from("test checkpoint consumer");
    let (mut owner, kit) = Vault::create_for_tests(&dir.path().join("bridge.rspass"), &password)?;
    owner.sync_attach(&folder)?;
    let mut item = login(owner.id(), "Before prune", "secret");
    let id = item.id;
    for n in 0..12 {
        item.title = format!("Revision {n}");
        owner.put(item.clone())?;
    }
    owner.compact_sync()?;
    assert!(owner.reclaim_sync()?);
    drop(owner);
    // The bridge has the pruned folder's cursors, but no cached prefix from another transport.
    let mut owner = Vault::unlock(
        &dir.path().join("bridge.rspass"),
        &password,
        &kit.secret_key,
    )?;
    owner.sync_attach_server(&server.url, None)?;
    let report = owner.sync_now()?;
    assert!(
        report.errors.is_empty() && report.transport_errors.is_empty(),
        "{report:?}"
    );
    item.title = "Update after importing the base".into();
    owner.put(item.clone())?;
    owner.sync_now()?;
    let mut peer = Vault::join_server(
        &server.url,
        owner.id(),
        &dir.path().join("peer.rspass"),
        &password,
        &kit.secret_key,
    )?;
    assert_eq!(peer.get(id)?.title, "Update after importing the base");

    // The bridge can later reclaim again even though its cache starts at a retained base.
    for revision in 0..14 {
        item.title = format!("After importing the base {revision}");
        owner.put(item.clone())?;
    }
    owner.compact_sync()?;
    for _ in 0..2 {
        peer.sync_now()?;
        owner.sync_now()?;
    }
    assert!(owner.reclaim_sync()?);
    assert_eq!(peer.get(id)?.title, item.title);
    Ok(())
}
