use super::{Error, ItemKind, Result, SecretText, Setup, TestServer, current, login};

#[test]
fn hotp_handoff_survives_a_relay_partition_and_restart() -> Result<()> {
    let (setup, mut a, mut b) = Setup::two_devices()?;
    let mut item = login(a.id(), "Counter login", "synthetic password");
    if let ItemKind::Login(login) = &mut item.kind {
        login.totp = Some(SecretText::from(
            "otpauth://hotp/Token?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0".to_owned(),
        ));
    }
    let id = item.id;
    a.put(item)?;
    a.sync_now()?;
    b.sync_now()?;
    a.sync_now()?;
    let b_id = current(&b)?;
    let database = setup.database();
    let addr = setup.server.addr;
    drop(setup.server);
    assert_eq!(a.consume_hotp(id)?.counter, 0);
    a.transfer_hotp(id, b_id)?;
    assert!(matches!(a.consume_hotp(id), Err(Error::HotpOtherDevice(_))));
    assert!(matches!(b.consume_hotp(id), Err(Error::HotpOtherDevice(_))));
    let server = TestServer::start_at(&database, &addr.to_string())?;
    a.sync_now()?;
    b.sync_now()?;
    assert_eq!(b.consume_hotp(id)?.counter, 1);
    assert!(matches!(a.consume_hotp(id), Err(Error::HotpOtherDevice(_))));
    drop(server);
    let relay = rusqlite::Connection::open(database)?;
    let (frames, exposed): (i64, i64) = relay.query_row(
        "SELECT COUNT(*), SUM(instr(frame, ?1) > 0 OR instr(frame, ?2) > 0) FROM frames",
        rusqlite::params![
            b"otpauth://hotp/".as_slice(),
            b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".as_slice()
        ],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert!(frames > 0);
    assert_eq!(exposed, 0);
    Ok(())
}
