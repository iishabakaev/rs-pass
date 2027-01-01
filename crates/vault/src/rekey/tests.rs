use super::*;
use rs_pass_sync_proto::membership::{Entry, Op};
use secrecy::ExposeSecret as _;

#[test]
fn direct_preflight_rejects_an_earlier_change_before_kit_delivery() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let password = SecretString::from("fixture");
    let path = dir.path().join("vault.rspass");
    let (mut original, kit) = Vault::create_for_tests(&path, &password)?;
    original.sync_attach_p2p(&crate::P2pSettings::default())?;
    drop(original);
    let mut rounds = 0;
    let refused = Vault::rekey_guarded(
        std::slice::from_ref(&path),
        &password,
        &kit.secret_key,
        None,
        |_| Ok(()),
        |v| {
            assert!(v.sync_p2p()?.is_some());
            rounds += 1;
            Err(Error::Rekeyed)
        },
        |_| panic!("another device already changed the key"),
    );
    assert!(matches!(refused, Err(Error::Rekeyed)));
    assert_eq!(rounds, 1);
    let old = Vault::unlock(&path, &password, &kit.secret_key)?;
    assert!(!old.pending_rekey()?);
    Ok(())
}

#[test]
fn lost_reply_reconciles_the_verified_log_before_resuming() -> Result<()> {
    interrupted_publication(false)
}

#[test]
fn failed_cursor_write_reconciles_the_verified_log_before_resuming() -> Result<()> {
    interrupted_publication(true)
}

fn interrupted_publication(cursor_failure: bool) -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let password = SecretString::from("fixture");
    let folder = dir.path().join("shared");
    let path = dir.path().join("vault.rspass");
    let paths = std::slice::from_ref(&path);
    let (mut v, old) = Vault::create_for_tests(&path, &password)?;
    v.local_put("receipt", b"before")?;
    v.sync_attach(&folder)?;
    v.sync_now()?;
    let mut peer = Vault::join(
        &folder,
        &dir.path().join("peer"),
        &password,
        &old.secret_key,
    )?;
    v.sync_now()?;
    let author = v.author.device;
    drop(v);
    let new = interrupt_folder(&path, &password, &old, cursor_failure)?;
    // A background sync can run at the next unlock before the user picks Resume.
    let mut restarted = Vault::unlock(&path, &password, &old.secret_key)?;
    assert!(matches!(restarted.sync_now(), Err(Error::KeyEpochConflict)));
    assert!(restarted.pending_rekey()?);
    drop(restarted);
    assert!(matches!(
        rekey_account(paths, &password, &old.secret_key),
        Err(Error::KeyEpochConflict)
    ));
    let wrong = Vault::rekey_guarded(
        paths,
        &password,
        &old.secret_key,
        Some(SecretKey::generate()?),
        |_| Ok(()),
        Vault::sync_now,
        |_| panic!("unexpected kit"),
    );
    assert!(matches!(wrong, Err(Error::Unlock)));
    let changed = Vault::rekey_guarded(
        paths,
        &password,
        &old.secret_key,
        Some(new.secret_key),
        |_| Ok(()),
        Vault::sync_now,
        |_| panic!("unexpected kit"),
    )?;
    assert!(changed.complete());
    let mut v = Vault::unlock(&path, &password, &changed.kit.secret_key)?;
    assert_eq!(
        v.local_get("receipt")?.as_deref(),
        Some(b"before".as_slice())
    );
    v.sync_now()?;
    assert!(matches!(peer.sync_now(), Err(Error::Rekeyed)));
    let joined = Vault::join(
        &folder,
        &dir.path().join("rejoined"),
        &password,
        &changed.kit.secret_key,
    )?;
    assert_eq!(v.member_key().to_text(), joined.member_key().to_text());
    let entries = crate::store::membership_entries(joined.store.conn())?;
    let successions = entries
        .iter()
        .filter_map(|(bytes, _)| Entry::from_cbor(bytes).ok())
        .filter(|entry| matches!(entry.op, Op::Succession { .. }))
        .count();
    assert_eq!(successions, 1);
    let log = v.open_transport()?.ok_or(Error::NotAttached)?.read(
        author,
        &v.roster()?.ok_or(Error::Format)?,
        None,
    )?;
    assert_one_succession(&log);
    Ok(())
}

fn interrupt_folder(
    path: &PathBuf,
    password: &SecretString,
    old: &EmergencyKit,
    cursor_failure: bool,
) -> Result<EmergencyKit> {
    let paths = std::slice::from_ref(path);
    let conn = rusqlite::Connection::open(path)?;
    if cursor_failure {
        conn.execute_batch("CREATE TRIGGER stop_cursor BEFORE UPDATE ON meta
            WHEN NEW.key = 'sync.own_cursor' AND EXISTS (SELECT 1 FROM meta WHERE key = 'rekey.entry')
            BEGIN SELECT RAISE(ABORT, 'cursor write'); END;")?;
    } else {
        crate::store::set_meta(&conn, LOST_REPLY, &true)?;
    }
    let mut delivered = None;
    let report = Vault::rekey_account_with_kit_delivery(paths, password, &old.secret_key, |kit| {
        delivered = Some(kit.secret_key.to_text());
        Ok(())
    })?;
    assert_eq!(report.not_rekeyed[0].stage, RekeyStage::Unconfirmed);
    assert_eq!(report.rekeyed, Vec::<PathBuf>::new());
    if cursor_failure {
        assert!(matches!(report.not_rekeyed[0].error, Error::Storage(_)));
        conn.execute_batch("DROP TRIGGER stop_cursor")?;
    } else {
        assert!(matches!(report.not_rekeyed[0].error, Error::Sync(_)));
        crate::store::set_meta(&conn, LOST_REPLY, &false)?;
    }
    let saved = delivered.ok_or(Error::Format)?;
    assert!(
        report
            .kit
            .secret_key
            .to_text()
            .expose_secret()
            .eq(saved.expose_secret())
    );
    Ok(report.kit)
}

const LOST_REPLY: &str = "test.drop-rekey-reply";

// The real folder accepted the frames, but the caller never saw the receipt.
pub(super) fn receive_reply(v: &Vault) -> Result<()> {
    if v.store.meta::<bool>(LOST_REPLY)?.unwrap_or(false) {
        return Err(rs_pass_sync_client::Error::Io {
            op: "receive append reply",
            source: std::io::ErrorKind::TimedOut.into(),
        }
        .into());
    }
    Ok(())
}

fn assert_one_succession(log: &rs_pass_sync_proto::LogRead) {
    let changes = log.frames.iter().filter(|frame| {
        matches!(&frame.payload,
        rs_pass_sync_proto::Payload::Membership(entry) if matches!(entry.op, Op::Succession { .. }))
    });
    assert_eq!(changes.count(), 1);
}

#[test]
fn direct_never_stages_a_second_succession_between_unlock_and_resume() -> Result<()> {
    for fail_cursor in [false, true] {
        let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
        let path = dir.path().join("vault.rspass");
        let paths = std::slice::from_ref(&path);
        let password = SecretString::from("fixture");
        let (mut original, old) = Vault::create_for_tests(&path, &password)?;
        let author = original.author.device;
        original.sync_attach_p2p(&crate::P2pSettings::default())?;
        original.p2p_prepare()?;
        if fail_cursor {
            original.store.conn().execute_batch(
                "CREATE TRIGGER stop_cursor BEFORE UPDATE ON meta
                WHEN NEW.key = 'sync.own_cursor'
                BEGIN SELECT RAISE(ABORT, 'cursor write'); END;",
            )?;
        } else {
            original.reject_rekey_header_for_tests(true)?;
        }
        drop(original);
        let report = Vault::rekey_guarded(
            paths,
            &password,
            &old.secret_key,
            None,
            |_| Ok(()),
            |v| {
                v.p2p_prepare()?;
                Ok(SyncReport::default())
            },
            |_| Ok(()),
        )?;
        let stage = if fail_cursor {
            RekeyStage::Unconfirmed
        } else {
            RekeyStage::Staged
        };
        assert_eq!(report.not_rekeyed[0].stage, stage);
        let mut interrupted = Vault::unlock(&path, &password, &old.secret_key)?;
        if fail_cursor {
            interrupted
                .store
                .conn()
                .execute_batch("DROP TRIGGER stop_cursor")?;
        } else {
            interrupted.reject_rekey_header_for_tests(false)?;
        }
        // Direct's ordinary preparation persists outbound frames before any network I/O.
        assert!(matches!(
            interrupted.p2p_prepare(),
            Err(Error::KeyEpochConflict)
        ));
        drop(interrupted);
        let done = Vault::rekey_guarded(
            paths,
            &password,
            &old.secret_key,
            Some(report.kit.secret_key),
            |_| Ok(()),
            |_| panic!("pending file"),
            |_| panic!("replacement kit"),
        )?;
        assert!(done.complete());
        let mut switched = Vault::unlock(&path, &password, &done.kit.secret_key)?;
        switched.p2p_prepare()?;
        let mut bytes = rs_pass_sync_proto::log_header().to_vec();
        let mut query = switched
            .store
            .conn()
            .prepare("SELECT frame FROM log_frames WHERE device_id = ?1 ORDER BY seq")?;
        for bytes_in_frame in query.query_map([author.as_bytes()], |r| r.get::<_, Vec<u8>>(0))? {
            bytes.extend(bytes_in_frame?);
        }
        let roster = switched.roster()?.ok_or(Error::Format)?;
        let log = rs_pass_sync_proto::read_log(&bytes, &roster, switched.id(), author, None)?;
        assert_one_succession(&log);
    }
    Ok(())
}
