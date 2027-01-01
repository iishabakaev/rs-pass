use std::time::{Duration, Instant};

use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::server::{Head, MAX_CHUNK};
use tokio::sync::oneshot;

use super::Sqlite;
use crate::store::{Append, Appended, CreateVault, NewFrame, RegisterDevice, SqliteTarget};

const VAULT: VaultId = VaultId::from_bytes([1; 16]);
const DEVICE: DeviceId = DeviceId::from_bytes([2; 16]);
const FRAME: usize = 1024 * 1024;
const PULLS: u32 = 4;

async fn file_store(dir: &tempfile::TempDir) -> anyhow::Result<Sqlite> {
    Sqlite::open(SqliteTarget::File(dir.path().join("server.sqlite3"))).await
}

/// A vault whose device log holds `MAX_CHUNK` bytes in 1 MiB frames.
async fn full_log(store: &Sqlite) -> anyhow::Result<()> {
    let created = store
        .create_vault(VAULT, vec![0; 64], None, 0, u64::MAX)
        .await?;
    assert_eq!(created, CreateVault::Created);
    let registered = store.register_device(VAULT, DEVICE, vec![0; 64], 8).await?;
    assert_eq!(registered, RegisterDevice::Registered);
    let count = MAX_CHUNK / FRAME;
    let frames = (0..count)
        .map(|_| NewFrame {
            bytes: vec![7; FRAME],
            item: None,
        })
        .collect();
    let appended = store
        .append(Append {
            mirror: None,
            vault: VAULT,
            device: DEVICE,
            expected: Head {
                seq: 0,
                hash: [0; 32],
            },
            join_version: 1,
            frames,
            head: Head {
                seq: count as u64,
                hash: [3; 32],
            },
            quota: u64::MAX,
        })
        .await?;
    assert_eq!(appended, Appended::Done);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn reads_do_not_wait_for_a_long_write_or_read() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = file_store(&dir).await?;
    store
        .create_vault(VAULT, vec![1], None, 0, u64::MAX)
        .await?;
    let (writer_ready, writing) = oneshot::channel();
    let (commit, finish_write) = oneshot::channel();
    let writer = {
        let store = store.clone();
        tokio::spawn(async move {
            store
                .run(move |conn| {
                    let tx = conn.transaction()?;
                    tx.execute("UPDATE vaults SET join_cbor = x'02'", [])?;
                    writer_ready.send(()).expect("writer ready");
                    if finish_write.blocking_recv().is_ok() {
                        tx.commit()?;
                    }
                    Ok(())
                })
                .await
        })
    };
    writing.await?;
    let (reader_ready, reading) = oneshot::channel();
    let (release, finish_read) = oneshot::channel();
    let reader = {
        let store = store.clone();
        tokio::spawn(async move {
            store
                .read(move |conn| {
                    let tx = conn.transaction()?;
                    let join = || tx.query_row("SELECT join_cbor FROM vaults", [], |r| r.get(0));
                    reader_ready.send(join()?).expect("reader ready");
                    let _ = finish_read.blocking_recv();
                    join()
                })
                .await
        })
    };
    let timeout = Duration::from_secs(5);
    let before: Vec<u8> = tokio::time::timeout(timeout, reading).await??;
    let other = tokio::time::timeout(timeout, store.join(VAULT)).await??;
    assert_eq!(before, [1]);
    assert_eq!(other.expect("vault exists").bytes, [1]);
    commit.send(()).expect("commit write");
    tokio::time::timeout(timeout, writer).await???;
    let after = tokio::time::timeout(timeout, store.join(VAULT)).await??;
    assert_eq!(after.expect("vault exists").bytes, [2]);
    release.send(()).expect("release reader");
    assert_eq!(reader.await??, [1]);
    Ok(())
}

#[tokio::test]
async fn pooled_connections_open_the_file_read_only() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = file_store(&dir).await?;
    let error = store
        .read(|conn| {
            conn.pragma_update(None, "query_only", false)?;
            conn.execute("DELETE FROM vaults", [])
        })
        .await
        .expect_err("native read-only flag rejects writes");
    assert_eq!(
        error
            .downcast_ref::<rusqlite::Error>()
            .and_then(rusqlite::Error::sqlite_error_code),
        Some(rusqlite::ErrorCode::ReadOnly)
    );
    store.ping().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn health_stays_fast_during_a_full_chunk_pull() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = file_store(&dir).await?;
    full_log(&store).await?;
    // Two open read connections, as on a server that has served requests before.
    if let Some(pool) = &store.readers {
        let _warm = (pool.get().await?, pool.get().await?);
    }
    // A first ping prepares its statement; under load a fast pull leaves room for one ping only.
    store.ping().await?;
    let pull = {
        let store = store.clone();
        tokio::spawn(async move {
            let start = Instant::now();
            for _ in 0..PULLS {
                let chunk = store.read_chunk(VAULT, DEVICE, 0, MAX_CHUNK).await?;
                assert_eq!(chunk.map(|c| c.frames.len()), Some(MAX_CHUNK));
            }
            anyhow::Ok(start.elapsed() / PULLS)
        })
    };
    let mut pings = Vec::new();
    while !pull.is_finished() {
        let start = Instant::now();
        store.ping().await?;
        pings.push(start.elapsed());
    }
    let per_pull = pull.await??;
    pings.sort();
    let at = |q: usize| {
        *pings
            .get(pings.len() * q / 100)
            .expect("pinged during the pull")
    };
    let (median, p99) = (at(50), at(99));
    eprintln!(
        "ping during 32 MiB pulls ({per_pull:?} each): {} pings, median {median:?}, p99 {p99:?}",
        pings.len()
    );
    // Idle machine: p99 < 10 ms. Asserted relative to the pull, robust to test load: a ping
    // queued behind pulls would wait half a pull on average.
    assert!(
        median * 4 < per_pull,
        "ping median {median:?}, pull {per_pull:?}"
    );
    Ok(())
}

#[tokio::test]
async fn memory_database_reads_through_the_writer() -> anyhow::Result<()> {
    let store = Sqlite::open(SqliteTarget::Memory).await?;
    assert!(store.readers.is_none());
    store
        .create_vault(VAULT, vec![0; 8], None, 0, u64::MAX)
        .await?;
    assert!(store.join(VAULT).await?.is_some());
    Ok(())
}

#[tokio::test]
async fn metadata_upgrades_preserve_logs_and_survive_reopen() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(
        dir.path().join("server.sqlite3"),
        include_bytes!("../../../tests/fixtures/sqlite-v4/server.sqlite3"),
    )?;
    std::fs::write(
        dir.path().join("server.sqlite3-wal"),
        include_bytes!("../../../tests/fixtures/sqlite-v4/server.sqlite3-wal"),
    )?;
    let store = file_store(&dir).await?;
    let before = store.admin_overview(None, 0).await?;
    assert!(!store.device_blocked(VAULT, DEVICE).await?);
    assert!(!store.admin_devices(VAULT, None).await?.expect("vault")[0].blocked);
    assert_eq!(before.vaults[0].last_sync_ms, None);
    assert_eq!(before.vaults[0].quota_bytes, None);
    assert_eq!(store.storage_default().await?, None);
    assert_eq!(
        store.join(VAULT).await?.expect("preserved join").bytes,
        [1, 2]
    );
    let chunk = store
        .read_chunk(VAULT, DEVICE, 0, 1024)
        .await?
        .expect("preserved log");
    assert_eq!(chunk.frames, [5, 6, 7]);
    assert_eq!(chunk.head.seq, 1);
    store.record_sync(VAULT, 1_234).await?;
    assert!(store.set_quota(VAULT, Some(567)).await?);
    store.set_storage_default(Some(789)).await?;
    assert!(store.set_device_blocked(VAULT, DEVICE, true).await?);
    drop(store);
    let reopened = file_store(&dir).await?;
    let after = reopened.admin_overview(None, 0).await?;
    assert_eq!(after.vaults[0].last_sync_ms, Some(1_234));
    assert_eq!(after.vaults[0].quota_bytes, Some(567));
    assert_eq!(reopened.storage_default().await?, Some(789));
    assert!(reopened.device_blocked(VAULT, DEVICE).await?);
    assert_eq!(
        serde_json::to_value(before.totals)?,
        serde_json::to_value(after.totals)?
    );
    Ok(())
}

#[tokio::test]
async fn sync_activity_does_not_queue_behind_a_busy_writer() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = file_store(&dir).await?;
    store
        .create_vault(VAULT, vec![1], None, 0, u64::MAX)
        .await?;
    let (locked, ready) = std::sync::mpsc::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let writer = std::sync::Arc::clone(&store.writer);
    let local_write = std::thread::spawn(move || {
        let _guard = writer.lock().expect("writer lock");
        locked.send(()).expect("signal locked");
        wait.recv().expect("release lock");
    });
    ready.recv()?;
    let busy = tokio::time::timeout(Duration::from_secs(1), store.record_sync(VAULT, 1)).await;
    release.send(())?;
    local_write.join().expect("writer thread");
    assert!(busy?.is_err());
    let other_process = rusqlite::Connection::open(dir.path().join("server.sqlite3"))?;
    other_process.execute_batch("BEGIN IMMEDIATE")?;
    let busy = tokio::time::timeout(Duration::from_secs(1), store.record_sync(VAULT, 2)).await?;
    assert!(busy.is_err());
    other_process.execute_batch("ROLLBACK")?;
    store.record_sync(VAULT, 3).await?;
    let overview = store.admin_overview(None, 0).await?;
    assert_eq!(overview.vaults[0].last_sync_ms, Some(3));
    Ok(())
}
