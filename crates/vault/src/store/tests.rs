use rs_pass_crypto::Signature;
use rs_pass_model::{DeviceId, Hlc, ItemId, Record, VaultId};

use super::{LATEST, Store};
use crate::Result;
use crate::record::SignedRecord;

const VAULT: VaultId = VaultId::from_bytes([7; 16]);

fn record(id: ItemId, wall: u64, counter: u32, device: u8) -> SignedRecord {
    SignedRecord {
        record: Record {
            id,
            vault_id: VAULT,
            hlc: Hlc::new(wall, counter),
            device: DeviceId::from_bytes([device; 16]),
            deleted: false,
            item_key: Vec::new(),
            index: Vec::new(),
            secret: Vec::new(),
        },
        signature: Signature::from_bytes(&[0; 64]),
    }
}

fn store() -> Result<(tempfile::TempDir, Store)> {
    let dir = tempfile::tempdir().map_err(|e| crate::Error::Io {
        op: "temp dir",
        source: e,
    })?;
    let store = Store::create(&dir.path().join("v"))?;
    Ok((dir, store))
}

#[test]
fn concurrent_creators_cannot_open_the_same_destination() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|source| crate::Error::Io {
        op: "temp dir",
        source,
    })?;
    let path = dir.path().join("vault");
    let start = std::sync::Barrier::new(2);
    let create = || {
        start.wait();
        Store::create(&path).map(drop)
    };
    let (a, b) = std::thread::scope(|scope| {
        let a = scope.spawn(create);
        (create(), a.join().expect("creator"))
    });
    assert!(matches!(
        (a, b),
        (Ok(()), Err(crate::Error::Exists(_))) | (Err(crate::Error::Exists(_)), Ok(()))
    ));
    Store::open(&path)?;
    Ok(())
}

#[test]
fn latest_is_the_newest_record_by_clock_then_device() -> Result<()> {
    let (_dir, store) = store()?;
    let (a, b) = (ItemId::from_bytes([1; 16]), ItemId::from_bytes([2; 16]));
    for signed in [
        record(a, 5, 0, 1),
        record(a, 5, 1, 1),
        record(a, 5, 1, 2),
        record(a, 4, 9, 3),
        record(b, 1, 0, 1),
    ] {
        store.insert(&signed)?;
    }
    let mut latest: Vec<_> = store
        .latest(VAULT)?
        .into_iter()
        .map(|s| (s.record.id, s.record.hlc, s.record.device))
        .collect();
    latest.sort_by_key(|(id, ..)| *id);
    assert_eq!(
        latest,
        [
            (a, Hlc::new(5, 1), DeviceId::from_bytes([2; 16])),
            (b, Hlc::new(1, 0), DeviceId::from_bytes([1; 16])),
        ]
    );
    let seen = store.last_seen()?;
    assert_eq!(seen.get(&DeviceId::from_bytes([1; 16])), Some(&5));
    assert_eq!(seen.get(&DeviceId::from_bytes([3; 16])), Some(&4));
    Ok(())
}

#[test]
fn latest_does_not_sort_every_revision() -> Result<()> {
    let (_dir, store) = store()?;
    let mut stmt = store
        .conn()
        .prepare(&format!("EXPLAIN QUERY PLAN {LATEST}"))?;
    let plan: Vec<String> = stmt
        .query_map([], |r| r.get(3))?
        .collect::<Result<_, _>>()?;
    assert!(
        plan.iter().all(|step| !step.contains("TEMP B-TREE")),
        "{plan:#?}"
    );
    Ok(())
}

#[test]
fn counts_match_the_rows_they_count() -> Result<()> {
    let (_dir, store) = store()?;
    let mine = DeviceId::from_bytes([1; 16]);
    for wall in 0..5 {
        store.insert(&record(ItemId::new_random(), wall, 0, 1))?;
        store.insert(&record(ItemId::new_random(), wall, 0, 2))?;
    }
    for after in [0, 3, 10] {
        assert_eq!(
            store.count_authored_after(mine, after)?,
            store.authored_after(VAULT, mine, after)?.len()
        );
    }
    super::put_entry(store.conn(), &[1; 32], b"a", false)?;
    super::put_entry(store.conn(), &[2; 32], b"b", true)?;
    super::put_entry(store.conn(), &[3; 32], b"c", false)?;
    assert_eq!(super::count_unpushed_entries(store.conn())?, 2);
    Ok(())
}
