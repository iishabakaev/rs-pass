use super::{
    Error, Item, ItemKind, Result, SecretText, Vault, VaultId, io, note, paired, pw, shut_down,
};

fn counter_item(vault: VaultId) -> Item {
    let mut item = note(vault, "HOTP");
    item.kind = ItemKind::Totp(rs_pass_model::Totp {
        issuer: None,
        account: None,
        uri: SecretText::from(
            "otpauth://hotp/Token?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0".to_owned(),
        ),
    });
    item
}

fn device_id(vault: &Vault) -> Result<rs_pass_model::DeviceId> {
    Ok(vault
        .devices()?
        .into_iter()
        .find(|device| device.current)
        .expect("current device")
        .id)
}

#[test]
fn hotp_authority_moves_between_direct_only_devices() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (mut a, mut b, _) = paired(root.path())?;
    let item = counter_item(a.vault.id());
    let id = item.id;
    a.vault.put(item)?;
    a.vault.sync_with_node(&a.node)?;
    a.source.serve(&a.vault)?;
    b.vault.sync_with_node(&b.node)?;
    assert!(matches!(
        b.vault.consume_hotp(id),
        Err(Error::HotpOtherDevice(_))
    ));
    assert_eq!(a.vault.consume_hotp(id)?.counter, 0);
    a.vault.transfer_hotp(id, device_id(&b.vault)?)?;
    // No sync round has put this committed handoff in the device log yet.
    assert!(matches!(
        a.vault.consume_hotp(id),
        Err(Error::HotpOtherDevice(_))
    ));
    assert!(matches!(
        b.vault.consume_hotp(id),
        Err(Error::HotpOtherDevice(_))
    ));
    a.vault.sync_with_node(&a.node)?;
    a.source.serve(&a.vault)?;
    b.vault.sync_with_node(&b.node)?;
    assert_eq!(b.vault.consume_hotp(id)?.counter, 1);
    shut_down([a.node, b.node]);
    Ok(())
}

#[test]
fn hotp_authority_moves_from_folder_to_direct_through_a_bridge() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (mut bridge, mut peer, key) = paired(root.path())?;
    // Publish the Direct-only device's certificate and history before the folder joins.
    peer.vault.put(note(peer.vault.id(), "peer"))?;
    peer.vault.sync_with_node(&peer.node)?;
    peer.source.serve(&peer.vault)?;
    bridge.vault.sync_with_node(&bridge.node)?;
    let folder = root.path().join("folder");
    std::fs::create_dir(&folder).map_err(io)?;
    bridge.vault.sync_attach(&folder)?;
    bridge.vault.sync_now_with_node(&bridge.node)?;
    let mut nearby = Vault::join(&folder, &root.path().join("nearby"), &pw(), &key)?;
    let item = counter_item(nearby.id());
    let id = item.id;
    nearby.put(item)?;
    assert_eq!(nearby.consume_hotp(id)?.counter, 0);
    nearby.sync_now()?;
    bridge.vault.sync_now_with_node(&bridge.node)?;
    bridge.source.serve(&bridge.vault)?;
    peer.vault.sync_with_node(&peer.node)?;
    assert!(matches!(
        peer.vault.consume_hotp(id),
        Err(Error::HotpOtherDevice(_))
    ));
    nearby.transfer_hotp(id, device_id(&peer.vault)?)?;
    assert!(matches!(
        nearby.consume_hotp(id),
        Err(Error::HotpOtherDevice(_))
    ));
    nearby.sync_now()?;
    bridge.vault.sync_now_with_node(&bridge.node)?;
    bridge.source.serve(&bridge.vault)?;
    peer.vault.sync_with_node(&peer.node)?;
    assert_eq!(peer.vault.consume_hotp(id)?.counter, 1);
    assert!(matches!(
        bridge.vault.consume_hotp(id),
        Err(Error::HotpOtherDevice(_))
    ));
    shut_down([bridge.node, peer.node]);
    Ok(())
}
