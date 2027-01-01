use super::*;
use rusqlite::Connection;

fn attachment(vault: &mut Vault, size: usize) -> Result<ItemId> {
    let mut item = login(vault.id(), "fixture", "local");
    item.attachments
        .add_bytes("data", &vec![7; size])
        .map_err(io)?;
    let id = item.id;
    vault.put(item)?;
    Ok(id)
}

#[test]
fn interrupted_second_request_resumes_the_signed_log_before_pulling() -> Result<()> {
    let (setup, mut a, mut b) = Setup::two_devices()?;
    let reply = login(a.id(), "from b", "local");
    let reply_id = reply.id;
    b.put(reply)?;
    b.sync_now()?;

    let size = 8 * 1024 * 1024;
    let ids = (0..5)
        .map(|_| attachment(&mut a, size))
        .collect::<Result<Vec<_>>>()?;
    let author = current(&a)?;
    let db = Connection::open(setup.database())?;
    let count = || {
        db.query_row(
            "SELECT count(*) FROM frames WHERE device_id=?1",
            [author.as_bytes()],
            |r| r.get::<_, usize>(0),
        )
    };
    assert_eq!(count()?, 1);
    // Three 8 MiB attachments fit beside the envelope. Reject the next append atomically.
    db.execute_batch(
        "CREATE TRIGGER reject_second BEFORE INSERT ON frames WHEN NEW.seq = 5
         BEGIN SELECT RAISE(ABORT, 'second request'); END;",
    )?;
    let failed = a.sync_now();
    assert!(failed.is_err());
    assert_eq!(count()?, 4, "{failed:?}");
    db.execute_batch("DROP TRIGGER reject_second")?;
    drop(a);
    let mut a = Vault::unlock(&setup.path("a.rspass"), &setup.password, &setup.secret_key)?;
    let report = a.sync_now()?;
    assert!(report.errors.is_empty(), "{report:?}");
    assert_eq!(a.get(reply_id)?.title, "from b");
    assert_eq!(b.sync_now()?.pulled, ids.len());
    for id in ids {
        let item = b.get(id)?;
        assert_eq!(
            item.attachments
                .get("data")
                .expect("delivered")
                .expose()
                .len(),
            size
        );
        assert!(b.history(id)?.is_empty());
    }
    assert_eq!(a.sync_now()?.pushed, 0);
    assert_eq!(b.sync_now()?.pulled, 0);
    assert_eq!(count()?, 6);
    Ok(())
}

#[test]
fn lower_request_limit_splits_only_between_frames_and_identifies_one_too_large() -> Result<()> {
    let dir = tempfile::tempdir().map_err(io)?;
    let server = TestServer::configured(
        rs_pass_server::Config {
            database_url: dir.path().join("relay.sqlite").display().to_string(),
            max_body_bytes: 16 * 1024,
            ..rs_pass_server::Config::default()
        },
        "127.0.0.1:0",
    )?;
    let (mut vault, _) =
        Vault::create_for_tests(&dir.path().join("a"), &SecretString::from("fixture"))?;
    vault.sync_attach_server(&server.url, None)?;
    for _ in 0..3 {
        attachment(&mut vault, 10 * 1024)?;
    }
    assert_eq!(vault.sync_now()?.pushed, 3);
    attachment(&mut vault, 20 * 1024)?;
    assert!(matches!(
        vault.sync_now(),
        Err(Error::Sync(rs_pass_sync_client::Error::Server {
            op: "push single log frame",
            status: 413,
            ..
        }))
    ));
    Ok(())
}
