use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::server::Head;

use crate::store::{
    Append, Appended, CreateVault, NewFrame, RegisterDevice, ReplaceJoin, SessionRow, Store,
};

const NOW_MS: u64 = 1_000;
const VAULT: VaultId = VaultId::from_bytes([1; 16]);
const OTHER: VaultId = VaultId::from_bytes([2; 16]);
const DEVICE: DeviceId = DeviceId::from_bytes([3; 16]);

async fn sqlite_stores() -> anyhow::Result<(tempfile::TempDir, [Store; 2])> {
    let dir = tempfile::tempdir()?;
    let url = format!("sqlite://{}", dir.path().join("server.sqlite3").display());
    let memory = Store::open("sqlite::memory:").await?;
    let file = Store::open(&url).await?;
    Ok((dir, [memory, file]))
}

#[tokio::test]
async fn empty_overview_reports_zero_totals() -> anyhow::Result<()> {
    let (_dir, stores) = sqlite_stores().await?;
    for store in stores {
        let overview = store.admin_overview(None, NOW_MS).await?;
        assert_eq!(
            serde_json::to_value(overview.totals)?,
            serde_json::json!({
                "vaults": 0, "stored_bytes": 0, "devices": 0, "active_sessions": 0,
            })
        );
        assert!(overview.vaults.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn pages_follow_raw_ids_and_keep_server_totals() -> anyhow::Result<()> {
    let (_dir, stores) = sqlite_stores().await?;
    for store in stores {
        let mut expected: Vec<_> = (0u128..103)
            .map(|id| VaultId::from_bytes((id * 37).to_le_bytes()))
            .collect();
        expected.sort_unstable_by_key(|id| *id.as_bytes());
        for &id in expected.iter().rev() {
            assert_eq!(
                store
                    .create_vault(id, vec![0xff; 2], None, 0, u64::MAX)
                    .await?,
                CreateVault::Created
            );
        }
        let first = store.admin_overview(None, NOW_MS).await?;
        assert_eq!(first.vaults.len(), 101);
        let cursor = first.vaults.last().expect("first page has 101 vaults").id;
        let second = store.admin_overview(Some(cursor), NOW_MS).await?;
        assert_eq!(second.vaults.len(), 2);
        assert!(
            second
                .vaults
                .iter()
                .all(|vault| vault.id.as_bytes() > cursor.as_bytes())
        );
        let ids: Vec<_> = first
            .vaults
            .iter()
            .chain(&second.vaults)
            .map(|vault| vault.id)
            .collect();
        assert_eq!(ids, expected);
        let totals = serde_json::json!({
            "vaults": 103, "stored_bytes": 206, "devices": 0, "active_sessions": 0,
        });
        assert_eq!(serde_json::to_value(first.totals)?, totals);
        assert_eq!(serde_json::to_value(second.totals)?, totals);
        let last = *expected.last().expect("seeded 103 vaults");
        let end = store.admin_overview(Some(last), NOW_MS).await?;
        assert!(end.vaults.is_empty());
        assert_eq!(serde_json::to_value(end.totals)?, totals);
    }
    Ok(())
}

async fn seed_usage_and_sessions(store: &Store) -> anyhow::Result<()> {
    for (vault, join_bytes) in [(VAULT, 7), (OTHER, 11)] {
        assert_eq!(
            store
                .create_vault(vault, vec![0xff; join_bytes], None, 0, u64::MAX)
                .await?,
            CreateVault::Created
        );
        assert_eq!(
            store.register_device(vault, DEVICE, vec![0xff], 8).await?,
            RegisterDevice::Registered
        );
    }
    let extra_device = DeviceId::from_bytes([4; 16]);
    assert_eq!(
        store
            .register_device(VAULT, extra_device, vec![0xff], 8)
            .await?,
        RegisterDevice::Registered
    );
    assert_eq!(
        store
            .append(Append {
                mirror: None,
                vault: VAULT,
                device: DEVICE,
                expected: Head {
                    seq: 0,
                    hash: [0; 32]
                },
                join_version: 1,
                frames: vec![
                    NewFrame {
                        bytes: vec![0xff; 5],
                        item: None
                    },
                    NewFrame {
                        bytes: vec![0xff; 13],
                        item: None
                    },
                ],
                head: Head {
                    seq: 2,
                    hash: [5; 32]
                },
                quota: u64::MAX,
            })
            .await?,
        Appended::Done
    );
    assert_eq!(
        store
            .replace_join(
                VAULT,
                vec![0xff; 9],
                None,
                store.join(VAULT).await?.expect("stored vault"),
                u64::MAX
            )
            .await?,
        ReplaceJoin::Replaced
    );
    for (hash, vault, expires_ms) in [
        (1, VAULT, NOW_MS - 1),
        (2, VAULT, NOW_MS),
        (3, VAULT, NOW_MS + 1),
        (4, OTHER, NOW_MS),
    ] {
        store
            .add_session(SessionRow {
                token_hash: [hash; 32],
                vault,
                device: DEVICE,
                expires_ms,
                now_ms: 0,
            })
            .await?;
    }
    Ok(())
}

#[tokio::test]
async fn overview_matches_usage_and_counts_only_unexpired_sessions() -> anyhow::Result<()> {
    let (_dir, stores) = sqlite_stores().await?;
    for store in stores {
        seed_usage_and_sessions(&store).await?;
        let overview = store.admin_overview(None, NOW_MS).await?;
        assert_eq!(
            serde_json::to_value(&overview.totals)?,
            serde_json::json!({
                "vaults": 2, "stored_bytes": 38, "devices": 3, "active_sessions": 3,
            })
        );
        assert_eq!(overview.vaults.len(), 2);
        for (vault, expected_bytes, expected_devices, expected_sessions) in
            [(VAULT, 27, 2, 2), (OTHER, 11, 1, 1)]
        {
            let row = overview
                .vaults
                .iter()
                .find(|row| row.id == vault)
                .expect("seeded vault");
            let usage = store.usage(vault).await?.expect("seeded vault usage");
            assert_eq!(row.stored_bytes, expected_bytes);
            assert_eq!(row.stored_bytes, usage.bytes);
            assert_eq!(row.devices, expected_devices);
            assert_eq!(row.devices, usage.devices);
            assert_eq!(row.active_sessions, expected_sessions);
        }
        let after = store.admin_overview(Some(VAULT), NOW_MS).await?;
        assert_eq!(after.vaults.len(), 1);
        assert_eq!(after.vaults.first().expect("other vault").id, OTHER);
        assert_eq!(
            serde_json::to_value(after.totals)?,
            serde_json::to_value(overview.totals)?
        );
        assert_eq!(
            store.session([1; 32], NOW_MS - 1).await?,
            Some((VAULT, DEVICE)),
            "reading the overview must not prune expired sessions"
        );
        let later = store.admin_overview(None, NOW_MS + 1).await?;
        assert_eq!(later.totals.active_sessions, 1);
        let sessions: Vec<_> = later
            .vaults
            .iter()
            .map(|vault| (vault.id, vault.active_sessions))
            .collect();
        assert_eq!(sessions, [(VAULT, 1), (OTHER, 0)]);
    }
    Ok(())
}

async fn check_session_revocation(store: &Store) -> anyhow::Result<()> {
    let before = store.admin_overview(None, NOW_MS).await?;
    assert!(store.revoke_sessions(VAULT).await?);
    assert!(store.revoke_sessions(VAULT).await?);
    assert!(!store.revoke_sessions(VaultId::from_bytes([9; 16])).await?);
    for hash in [1, 2, 3] {
        assert_eq!(store.session([hash; 32], 0).await?, None);
    }
    assert_eq!(store.session([4; 32], 0).await?, Some((OTHER, DEVICE)));
    let after = store.admin_overview(None, NOW_MS).await?;
    let mut expected = serde_json::to_value(before.totals)?;
    expected["active_sessions"] = 1.into();
    assert_eq!(serde_json::to_value(after.totals)?, expected);
    for (old, new) in before.vaults.into_iter().zip(after.vaults) {
        let mut expected = serde_json::to_value(&old)?;
        if old.id == VAULT {
            expected["active_sessions"] = 0.into();
        }
        assert_eq!(serde_json::to_value(new)?, expected);
    }
    Ok(())
}

#[tokio::test]
async fn revoking_sessions_is_vault_scoped_idempotent_and_persistent() -> anyhow::Result<()> {
    let (dir, stores) = sqlite_stores().await?;
    for store in stores {
        seed_usage_and_sessions(&store).await?;
        check_session_revocation(&store).await?;
    }
    let url = format!("sqlite://{}", dir.path().join("server.sqlite3").display());
    let reopened = Store::open(&url).await?;
    for hash in [1, 2, 3] {
        assert_eq!(reopened.session([hash; 32], 0).await?, None);
    }
    assert_eq!(reopened.session([4; 32], 0).await?, Some((OTHER, DEVICE)));
    Ok(())
}

async fn check_sync_activity(store: &Store) -> anyhow::Result<()> {
    let initial = store.admin_overview(None, NOW_MS).await?;
    assert!(initial.vaults.iter().all(|row| row.last_sync_ms.is_none()));
    store.record_sync(VAULT, 0).await?;
    store.record_sync(VAULT, 2_000).await?;
    // Delayed concurrent requests and a clock adjustment must not move activity backwards.
    store.record_sync(VAULT, 1_000).await?;
    store.record_sync(VAULT, 3_000).await?;
    store.record_sync(VAULT, 3_000).await?;
    store.record_sync(VAULT, 500).await?;
    let missing = VaultId::from_bytes([9; 16]);
    store.record_sync(missing, 9_000).await?;
    let updated = store.admin_overview(None, NOW_MS).await?;
    assert_eq!(updated.vaults.len(), 2);
    assert_eq!(updated.vaults[0].last_sync_ms, Some(3_000));
    assert_eq!(updated.vaults[1].last_sync_ms, None);
    assert!(store.join(missing).await?.is_none());
    Ok(())
}

#[tokio::test]
async fn sync_activity_is_monotonic_and_scoped_to_existing_vaults() -> anyhow::Result<()> {
    let (_dir, stores) = sqlite_stores().await?;
    for store in stores {
        seed_usage_and_sessions(&store).await?;
        check_sync_activity(&store).await?;
        store.delete_vault(VAULT).await?;
        store.record_sync(VAULT, 4_000).await?;
        assert_eq!(store.admin_overview(None, NOW_MS).await?.vaults.len(), 1);
        store
            .create_vault(VAULT, vec![1], None, 0, u64::MAX)
            .await?;
        let recreated = store.admin_overview(None, NOW_MS).await?;
        assert_eq!(recreated.vaults[0].last_sync_ms, None);
    }
    Ok(())
}

#[cfg(feature = "postgres")]
async fn check_locked_postgres_activity(store: &Store) -> anyhow::Result<()> {
    let Store::Postgres(postgres) = store else {
        anyhow::bail!("expected Postgres");
    };
    let mut client = postgres.client().await?;
    let tx = client.transaction().await?;
    tx.query_one(
        "SELECT id FROM vaults WHERE id = $1 FOR UPDATE",
        &[&VAULT.as_bytes().as_slice()],
    )
    .await?;
    let busy = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        store.record_sync(VAULT, 4_000),
    )
    .await;
    tx.rollback().await?;
    busy??;
    let skipped = store.admin_overview(None, NOW_MS).await?;
    assert_eq!(skipped.vaults[0].last_sync_ms, Some(3_000));
    store.record_sync(VAULT, 5_000).await?;
    let updated = store.admin_overview(None, NOW_MS).await?;
    assert_eq!(updated.vaults[0].last_sync_ms, Some(5_000));
    Ok(())
}

#[cfg(feature = "postgres")]
async fn check_revoke_during_vault_deletion(store: &Store) -> anyhow::Result<()> {
    use std::time::Duration;

    let Store::Postgres(postgres) = store else {
        anyhow::bail!("expected Postgres");
    };
    let vault = VaultId::new_random();
    store
        .create_vault(vault, vec![1], None, 0, u64::MAX)
        .await?;
    store
        .add_session(SessionRow {
            token_hash: [6; 32],
            vault,
            device: DEVICE,
            expires_ms: NOW_MS,
            now_ms: 0,
        })
        .await?;
    let mut owner = postgres.client().await?;
    let observer = postgres.client().await?;
    let tx = owner.transaction().await?;
    let owner_pid: i32 = tx.query_one("SELECT pg_backend_pid()", &[]).await?.get(0);
    let id = vault.as_bytes().as_slice();
    tx.execute("DELETE FROM sessions WHERE vault_id = $1", &[&id])
        .await?;
    let mut revoke = {
        let store = store.clone();
        tokio::spawn(async move { store.revoke_sessions(vault).await })
    };
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let blocked: bool = observer
                .query_one(
                    "SELECT EXISTS (
                        SELECT 1 FROM pg_stat_activity
                        WHERE query = 'DELETE FROM sessions WHERE vault_id = $1'
                        AND $1 = ANY(pg_blocking_pids(pid))
                    )",
                    &[&owner_pid],
                )
                .await?
                .get(0);
            if blocked {
                break;
            }
        }
        assert_eq!(
            tx.execute("DELETE FROM vaults WHERE id = $1", &[&id])
                .await?,
            1
        );
        tx.commit().await?;
        assert!((&mut revoke).await??);
        Ok::<_, anyhow::Error>(())
    })
    .await;
    revoke.abort();
    result??;
    assert!(store.join(vault).await?.is_none());
    assert_eq!(store.session([6; 32], 0).await?, None);
    Ok(())
}

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires an empty disposable Postgres database in RS_PASS_TEST_POSTGRES_URL"]
async fn postgres_overview_uses_live_counts_and_exclusive_bytea_cursor() -> anyhow::Result<()> {
    let url = std::env::var("RS_PASS_TEST_POSTGRES_URL")?;
    anyhow::ensure!(
        url.starts_with("postgres://") || url.starts_with("postgresql://"),
        "RS_PASS_TEST_POSTGRES_URL must select Postgres"
    );
    let store = Store::open(&url).await?;
    let empty = store.admin_overview(None, NOW_MS).await?;
    assert_eq!(
        serde_json::to_value(empty.totals)?,
        serde_json::json!({
            "vaults": 0, "stored_bytes": 0, "devices": 0, "active_sessions": 0,
        })
    );
    assert!(empty.vaults.is_empty());
    seed_usage_and_sessions(&store).await?;
    check_sync_activity(&store).await?;
    check_locked_postgres_activity(&store).await?;
    let overview = store.admin_overview(None, NOW_MS).await?;
    let totals = serde_json::json!({
        "vaults": 2, "stored_bytes": 38, "devices": 3, "active_sessions": 3,
    });
    assert_eq!(serde_json::to_value(&overview.totals)?, totals);
    let ids: Vec<_> = overview.vaults.iter().map(|row| row.id).collect();
    assert_eq!(ids, [VAULT, OTHER]);
    for (row, expected_sessions) in overview.vaults.iter().zip([2, 1]) {
        let usage = store.usage(row.id).await?.expect("seeded vault usage");
        assert_eq!(row.stored_bytes, usage.bytes);
        assert_eq!(row.devices, usage.devices);
        assert_eq!(row.active_sessions, expected_sessions);
    }
    let after = store.admin_overview(Some(VAULT), NOW_MS).await?;
    let ids: Vec<_> = after.vaults.iter().map(|row| row.id).collect();
    assert_eq!(ids, [OTHER]);
    assert_eq!(serde_json::to_value(after.totals)?, totals);
    let end = store.admin_overview(Some(OTHER), NOW_MS).await?;
    assert!(end.vaults.is_empty());
    assert_eq!(serde_json::to_value(end.totals)?, totals);
    assert_eq!(
        store.session([1; 32], NOW_MS - 1).await?,
        Some((VAULT, DEVICE)),
        "reading the overview must not prune expired sessions"
    );
    let later = store.admin_overview(None, NOW_MS + 1).await?;
    assert_eq!(later.totals.active_sessions, 1);
    let sessions: Vec<_> = later
        .vaults
        .iter()
        .map(|vault| (vault.id, vault.active_sessions))
        .collect();
    assert_eq!(sessions, [(VAULT, 1), (OTHER, 0)]);
    check_session_revocation(&store).await?;
    assert!(store.delete_vault(VAULT).await?);
    store
        .add_session(SessionRow {
            token_hash: [5; 32],
            vault: VAULT,
            device: DEVICE,
            expires_ms: NOW_MS,
            now_ms: 0,
        })
        .await?;
    let remaining = store.admin_overview(None, NOW_MS).await?;
    assert_eq!(
        serde_json::to_value(remaining.totals)?,
        serde_json::json!({
            "vaults": 1, "stored_bytes": 11, "devices": 1, "active_sessions": 1,
        })
    );
    assert_eq!(remaining.vaults.len(), 1);
    assert_eq!(remaining.vaults.first().expect("remaining vault").id, OTHER);
    assert!(store.delete_vault(OTHER).await?);
    check_revoke_during_vault_deletion(&store).await?;
    Ok(())
}

#[tokio::test]
async fn overview_excludes_sessions_for_deleted_vaults() -> anyhow::Result<()> {
    let (_dir, stores) = sqlite_stores().await?;
    for store in stores {
        seed_usage_and_sessions(&store).await?;
        assert!(store.delete_vault(VAULT).await?);
        // A login that already read the vault can finish after its deletion.
        store
            .add_session(SessionRow {
                token_hash: [5; 32],
                vault: VAULT,
                device: DEVICE,
                expires_ms: NOW_MS,
                now_ms: 0,
            })
            .await?;
        let overview = store.admin_overview(None, NOW_MS).await?;
        assert_eq!(
            serde_json::to_value(overview.totals)?,
            serde_json::json!({
                "vaults": 1, "stored_bytes": 11, "devices": 1, "active_sessions": 1,
            })
        );
        assert_eq!(overview.vaults.len(), 1);
        assert_eq!(overview.vaults.first().expect("remaining vault").id, OTHER);
    }
    Ok(())
}
