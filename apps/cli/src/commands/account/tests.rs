use super::*;

#[test]
fn post_rekey_reports_transport_and_device_failures_with_retry_codes() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("Work.rspass");
    let pw = SecretString::from("fixture");
    let (mut original, old) = Vault::create_for_tests(&path, &pw)?;
    original.sync_attach(&dir.path().join("folder"))?;
    original.sync_now()?;
    original.sync_attach_p2p(&rs_pass_vault::P2pSettings::default())?;
    drop(original);
    let mut rounds = 0;
    let changed = Vault::rekey_guarded(
        std::slice::from_ref(&path),
        &pw,
        &old.secret_key,
        None,
        |_| Ok(()),
        |v| {
            assert!(v.sync_p2p()?.is_some() && v.sync_folder()?.is_some());
            rounds += 1;
            // Complete the folder's initial history reconciliation. Direct is stubbed.
            let folder = v.sync_targets()?.remove(0);
            let join = folder.fetch_join()?;
            let round = v.sync_prepare_at(&folder, join.as_ref())?;
            let folder = v.sync_finish(round.exchange()?)?;
            assert!(folder.exchanged);
            Ok(folder)
        },
        |_| Ok(()),
    )?;
    assert_eq!(rounds, 1);
    assert!(changed.complete());
    let report = SyncReport {
        exchanged: true,
        unreachable_peers: 1,
        transport_errors: vec![("folder", Error::NotAttached)],
        errors: vec![(rs_pass_model::DeviceId::from_bytes([7; 16]), Error::Revoked)],
        ..SyncReport::default()
    };
    let mut warnings = Vec::new();
    report_sync(&path, report, |message| warnings.push(message));
    assert_eq!(warnings.len(), 3);
    assert!(warnings[2].contains("CLI-ACCOUNT-P2P-CONNECT"));
    assert!(warnings[0].contains("folder"));
    assert!(warnings[1].contains("device"));
    for warning in warnings {
        assert!(warning.contains("[CLI-ACCOUNT-"));
        assert!(warning.contains("rs-pass sync"));
        assert!(warning.contains("new Secret Key"));
    }
    let file = Vault::unlock(&path, &pw, &changed.kit.secret_key)?;
    assert!(file.sync_p2p()?.is_some() && file.sync_folder()?.is_some());
    assert!(Vault::unlock(&path, &pw, &old.secret_key).is_err());
    Ok(())
}
