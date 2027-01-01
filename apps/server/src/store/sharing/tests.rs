use rs_pass_model::{ShareId, VaultId};
use rs_pass_sync_proto::server::sharing::{Issue, Parcel};

use super::{ShareLookup, Store, VerifiedShare};
use crate::store::CreateVault;

#[tokio::test]
async fn snapshot_delivery_uses_clock_boundaries_and_atomic_openings() -> anyhow::Result<()> {
    let mut stores = vec![Store::open("sqlite::memory:").await?];
    if let Ok(url) = std::env::var("RS_PASS_SHARE_TEST_POSTGRES") {
        stores.push(Store::open(&url).await?);
    }
    for store in stores {
        let vault = VaultId::new_random();
        assert_eq!(
            store
                .create_vault(vault, vec![1], None, 0, u64::MAX)
                .await?,
            CreateVault::Created
        );
        emergency(&store, vault).await?;
        unavailable_emergency(&store, vault).await?;
        escrow(&store, vault).await?;
        link(&store, vault).await?;
        assert!(store.delete_vault(vault).await?);
        assert!(store.list_shares(vault, 1).await?.is_empty());
    }
    Ok(())
}

fn fixture(vault: VaultId, delay_ms: u64, openings: u32) -> (Issue, impl Fn(u64) -> VerifiedShare) {
    let id = ShareId::new_random();
    let verifier = [4; 32];
    let share = Issue {
        id,
        lifetime_ms: 50,
        verifier,
        openings,
        delay_ms,
        escrow_signer: None,
        parcel: Parcel {
            ciphertext: vec![7; 80],
            wrapped_key: (delay_ms > 0).then(|| vec![3; 80]),
        },
    };
    let at = move |now| VerifiedShare {
        lookup: ShareLookup { vault, id, now },
        verifier,
    };
    (share, at)
}

async fn emergency(store: &Store, vault: VaultId) -> anyhow::Result<()> {
    let (issue, at) = fixture(vault, 10, 0);
    assert!(store.issue_share(vault, 100, issue).await?);
    assert!(store.deliver_share(at(110), true).await?.is_none());
    assert_eq!(
        store.request_share(at(110)).await?.and_then(|s| s.ready_ms),
        Some(120)
    );
    assert_eq!(
        store.request_share(at(113)).await?.and_then(|s| s.ready_ms),
        Some(120)
    );
    assert!(store.deliver_share(at(119), true).await?.is_none());
    assert!(store.deliver_share(at(120), false).await?.is_none());
    assert!(store.deliver_share(at(120), true).await?.is_some());
    assert!(store.deliver_share(at(150), true).await?.is_none());
    Ok(())
}

async fn unavailable_emergency(store: &Store, vault: VaultId) -> anyhow::Result<()> {
    let (cancelled, at) = fixture(vault, 10, 0);
    assert!(store.issue_share(vault, 100, cancelled).await?);
    assert!(store.request_share(at(115)).await?.is_some());
    assert!(store.revoke_share(at(116).lookup).await?);
    assert!(store.deliver_share(at(125), true).await?.is_none());

    let (too_late, at) = fixture(vault, 10, 0);
    assert!(store.issue_share(vault, 100, too_late).await?);
    assert!(store.request_share(at(140)).await?.is_none());
    assert!(store.deliver_share(at(149), true).await?.is_none());
    Ok(())
}

async fn link(store: &Store, vault: VaultId) -> anyhow::Result<()> {
    let (issue, at) = fixture(vault, 0, 1);
    assert!(store.issue_share(vault, 100, issue).await?);
    let wrong = VerifiedShare {
        verifier: [9; 32],
        ..at(110)
    };
    assert!(store.deliver_share(wrong, false).await?.is_none());
    let (left, right) = tokio::join!(
        store.deliver_share(at(110), false),
        store.deliver_share(at(110), false)
    );
    assert_ne!(left?.is_some(), right?.is_some());
    assert!(store.deliver_share(at(110), false).await?.is_none());

    let (expires, at) = fixture(vault, 0, 2);
    assert!(store.issue_share(vault, 100, expires).await?);
    assert!(store.deliver_share(at(149), false).await?.is_some());
    assert!(store.deliver_share(at(150), false).await?.is_none());
    Ok(())
}

async fn escrow(store: &Store, vault: VaultId) -> anyhow::Result<()> {
    let (mut initial, at) = fixture(vault, 10, 0);
    initial.escrow_signer = Some([4; 32]);
    assert!(store.issue_share(vault, 100, initial).await?);
    let pending = store.request_share(at(110)).await?.expect("pending");
    assert!(pending.escrow);
    let replacement = Parcel {
        ciphertext: vec![5; 80],
        wrapped_key: Some(vec![6; 80]),
    };
    assert_eq!(store.escrow_signer(at(115).lookup).await?, Some([4; 32]));
    assert!(store.refresh_escrow(at(115), replacement.clone()).await?);
    let still_pending = store.request_share(at(117)).await?.expect("pending");
    assert_eq!(
        (still_pending.ready_ms, still_pending.expires_ms),
        (pending.ready_ms, pending.expires_ms)
    );
    assert!(store.deliver_share(at(119), true).await?.is_none());
    let delivered = store.deliver_share(at(120), true).await?.expect("ready");
    assert_eq!(delivered.ciphertext, replacement.ciphertext);
    assert!(store.revoke_share(at(121).lookup).await?);
    assert!(!store.refresh_escrow(at(122), replacement).await?);
    Ok(())
}
