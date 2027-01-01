//! Postgres lock-order regression for relay-local device blocks.

#[cfg(feature = "postgres")]
use crate::store::Store;

#[cfg(feature = "postgres")]
#[tokio::test]
#[ignore = "requires a disposable Postgres database in RS_PASS_TEST_POSTGRES_URL"]
async fn postgres_device_block_waiting_on_deletion_never_holds_vault_lock() -> anyhow::Result<()> {
    use std::time::Duration;

    use rs_pass_model::{DeviceId, VaultId};

    let url = std::env::var("RS_PASS_TEST_POSTGRES_URL")?;
    anyhow::ensure!(
        url.starts_with("postgres://") || url.starts_with("postgresql://"),
        "RS_PASS_TEST_POSTGRES_URL must select Postgres"
    );
    let store = Store::open(&url).await?;
    let Store::Postgres(postgres) = &store else {
        anyhow::bail!("expected Postgres");
    };
    let vault = VaultId::new_random();
    let device = DeviceId::new_random();
    store
        .create_vault(vault, vec![1], None, 0, u64::MAX)
        .await?;
    store.register_device(vault, device, vec![1], 1).await?;
    let mut owner = postgres.client().await?;
    let observer = postgres.client().await?;
    let tx = owner.transaction().await?;
    let owner_pid: i32 = tx.query_one("SELECT pg_backend_pid()", &[]).await?.get(0);
    let id = vault.as_bytes().as_slice();
    tx.execute("DELETE FROM devices WHERE vault_id = $1", &[&id])
        .await?;
    let mut block = {
        let store = store.clone();
        tokio::spawn(async move { store.set_device_blocked(vault, device, true).await })
    };
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let blocked: bool = observer.query_one(
                "SELECT EXISTS (
                    SELECT 1 FROM pg_stat_activity
                    WHERE query = 'UPDATE devices SET server_blocked = $3 WHERE vault_id = $1 AND device_id = $2'
                    AND $1 = ANY(pg_blocking_pids(pid))
                )",
                &[&owner_pid],
            ).await?.get(0);
            if blocked { break; }
        }
        // Deletion already owns the device row; it must still acquire the vault row.
        assert_eq!(tx.execute("DELETE FROM vaults WHERE id = $1", &[&id]).await?, 1);
        tx.commit().await?;
        assert!(!(&mut block).await??, "the registered device was deleted");
        Ok::<_, anyhow::Error>(())
    }).await;
    block.abort();
    result??;
    assert!(store.join(vault).await?.is_none());
    Ok(())
}
