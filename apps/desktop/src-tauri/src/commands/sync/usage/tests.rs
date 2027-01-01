use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use secrecy::SecretString;
use tokio::io::AsyncWriteExt;

use super::usage;
use crate::commands::sync::status;
use crate::commands::tests::{PASSWORD, personal, server, session};
use crate::commands::vault;
use crate::error::{CommandResult, ErrorCode};

#[test]
fn usage_requires_an_unlocked_vault_and_only_reads_server_attachments() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    assert!(usage(&s, id)?.is_none());
    s.with_vault_id(id, |v| Ok(v.sync_attach(dir.path())?))?;
    assert!(usage(&s, id)?.is_none());
    assert_eq!(
        usage(&s, rs_pass_model::VaultId::new_random())
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );
    s.lock();
    assert_eq!(usage(&s, id).unwrap_err().code, ErrorCode::Locked);
    Ok(())
}

#[test]
fn stalled_usage_releases_account_lock_and_keeps_sync_status_unchanged() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let upstream = server(&dir);
    let target = upstream.url.trim_start_matches("http://").to_owned();
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    let (accepted_tx, accepted_rx) = mpsc::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let stalled = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stalled);
    runtime.spawn(async move {
        loop {
            let Ok(Ok((mut socket, _))) =
                tokio::time::timeout(Duration::from_secs(5), listener.accept()).await
            else {
                return;
            };
            if !flag.load(Ordering::SeqCst) {
                let target = target.clone();
                tokio::spawn(async move {
                    if let Ok(mut upstream) = tokio::net::TcpStream::connect(target).await {
                        let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
                    }
                });
                continue;
            }
            let _ = accepted_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(5), release_rx).await;
            let _ = socket
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            return;
        }
    });
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = personal(&s);
    s.with_vault_id(id, |v| Ok(v.sync_attach_server(&url, None)?))?;
    stalled.store(true, Ordering::SeqCst);

    std::thread::scope(|scope| {
        let request = scope.spawn(|| usage(&s, id));
        accepted_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("usage started");
        let (read_tx, read_rx) = mpsc::channel();
        let session = &s;
        scope.spawn(move || {
            let _ = read_tx.send(status(session, id));
        });
        let readable = read_rx.recv_timeout(Duration::from_secs(1));
        let _ = release_tx.send(());
        let before = readable.expect("account remains readable during HTTP")?;
        assert_eq!(before.server.as_deref(), Some(url.as_str()));
        assert!(request.join().expect("usage thread").is_err());
        let after = status(&s, id)?;
        assert_eq!(after.last_error, before.last_error);
        assert_eq!(after.last_sync, before.last_sync);
        Ok(())
    })
}
