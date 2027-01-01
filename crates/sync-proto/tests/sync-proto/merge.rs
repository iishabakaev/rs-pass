//! Merge laws: convergence under any delivery order, idempotence, tombstones.

use proptest::prelude::*;
use rs_pass_model::{
    DeviceId, Hlc, Item, ItemId, ItemKind, Login, Note, SecretText, Timestamp, VaultId,
};
use rs_pass_sync_proto::{Entry, ItemState, Result, Stamp, merge};

fn stamp(wall: u64, device: u8) -> Stamp {
    Stamp {
        hlc: Hlc::new(wall, 0),
        device: DeviceId::from_bytes([device; 16]),
    }
}

fn base() -> Item {
    Item {
        id: ItemId::from_bytes([7; 16]),
        vault_id: VaultId::from_bytes([1; 16]),
        title: "Mail".into(),
        tags: vec!["work".into()],
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(0),
        modified: Timestamp(0),
        kind: ItemKind::Login(Login {
            username: Some("alice".into()),
            password: Some(SecretText::from("p0".to_owned())),
            ..Login::default()
        }),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
    }
}

#[derive(Debug, Clone)]
enum Op {
    Title(String),
    Username(String),
    Password(String),
    Favorite(bool),
    Tags(Vec<String>),
    Notes(Option<String>),
    ToNote(String),
    ToLogin(String),
    Trash(Option<i64>),
    Purge,
    /// Device syncs two known states.
    Merge(usize),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        "[a-c]{1,3}".prop_map(Op::Title),
        "[a-c]{1,3}".prop_map(Op::Username),
        "[a-c]{1,3}".prop_map(Op::Password),
        any::<bool>().prop_map(Op::Favorite),
        proptest::collection::vec("[a-b]", 0..3).prop_map(Op::Tags),
        proptest::option::of("[a-c]{1,3}").prop_map(Op::Notes),
        "[a-c]{1,3}".prop_map(Op::ToNote),
        "[a-c]{1,3}".prop_map(Op::ToLogin),
        proptest::option::of(0i64..5).prop_map(Op::Trash),
        Just(Op::Purge),
        any::<usize>().prop_map(Op::Merge),
    ]
}

fn edit(item: &Item, op: &Op) -> Item {
    let mut next = item.clone();
    match (op, &mut next.kind) {
        (Op::Title(t), _) => next.title.clone_from(t),
        (Op::Username(u), ItemKind::Login(l)) => l.username = Some(u.clone()),
        (Op::Password(p), ItemKind::Login(l)) => l.password = Some(SecretText::from(p.clone())),
        (Op::Favorite(f), _) => next.favorite = *f,
        (Op::Tags(t), _) => next.tags.clone_from(t),
        (Op::Notes(n), _) => next.notes = n.clone().map(SecretText::from),
        (Op::ToNote(b), _) => {
            next.kind = ItemKind::Note(Note {
                body: SecretText::from(b.clone()),
            });
        }
        (Op::ToLogin(u), _) => {
            next.kind = ItemKind::Login(Login {
                username: Some(u.clone()),
                ..Login::default()
            });
        }
        (Op::Trash(t), _) => next.deleted_at = t.map(Timestamp),
        _ => {}
    }
    next
}

/// Entries produced by devices 0..3 editing and syncing, each op with a fresh, higher stamp.
fn history(ops: &[(u8, usize, Op)]) -> Result<Vec<Entry>> {
    let mut entries = vec![Entry::Live(Box::new(ItemState::new(base(), stamp(1, 0))))];
    for (i, (device, parent, op)) in ops.iter().enumerate() {
        let wall = u64::try_from(i).unwrap_or(u64::MAX) + 2;
        let parent = entries.get(parent % entries.len()).cloned();
        let Some(parent) = parent else { continue };
        let next = match (op, &parent) {
            (Op::Merge(other), _) => {
                let other = entries
                    .get(other % entries.len())
                    .cloned()
                    .unwrap_or(parent.clone());
                merge(&parent, &other)?.entry
            }
            (Op::Purge, _) => Entry::Tombstone {
                id: parent.id(),
                stamp: stamp(wall, *device),
            },
            (_, Entry::Live(state)) => Entry::Live(Box::new(
                state.touch(edit(&state.item, op), stamp(wall, *device))?,
            )),
            (_, Entry::Tombstone { .. }) => parent.clone(),
        };
        entries.push(next);
    }
    Ok(entries)
}

fn canonical(entry: &Entry) -> Result<Vec<u8>> {
    Ok(match entry {
        Entry::Live(state) => state.to_cbor()?.to_vec(),
        Entry::Tombstone { stamp, .. } => format!("tombstone {stamp:?}").into_bytes(),
    })
}

fn fold(entries: &[Entry]) -> Result<Option<Entry>> {
    let mut acc: Option<Entry> = None;
    for e in entries {
        acc = Some(match acc {
            None => e.clone(),
            Some(a) => merge(&a, e)?.entry,
        });
    }
    Ok(acc)
}

fn scenario() -> impl Strategy<Value = Vec<(u8, usize, Op)>> {
    proptest::collection::vec((0u8..3, any::<usize>(), op()), 0..16)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn any_delivery_order_converges(ops in scenario(), seed in any::<u64>()) {
        let entries = history(&ops)?;
        let mut shuffled = entries.clone();
        // Deterministic shuffle from seed.
        let len = shuffled.len();
        for i in (1..len).rev() {
            let j = usize::try_from(seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(i as u64) % (i as u64 + 1)).unwrap_or(0);
            shuffled.swap(i, j);
        }
        let a = fold(&entries)?;
        let b = fold(&shuffled)?;
        prop_assert_eq!(a.as_ref().map(canonical).transpose()?, b.as_ref().map(canonical).transpose()?);
    }

    #[test]
    fn merge_is_commutative_and_idempotent(ops in scenario(), i in any::<usize>(), j in any::<usize>()) {
        let entries = history(&ops)?;
        let (Some(a), Some(b)) = (entries.get(i % entries.len()), entries.get(j % entries.len())) else {
            return Ok(());
        };
        let ab = merge(a, b)?.entry;
        prop_assert_eq!(canonical(&ab)?, canonical(&merge(b, a)?.entry)?);
        prop_assert_eq!(canonical(&merge(a, a)?.entry)?, canonical(a)?);
        prop_assert_eq!(canonical(&merge(&ab, b)?.entry)?, canonical(&ab)?);
    }

    #[test]
    fn tombstone_absorbs_everything(ops in scenario()) {
        let entries = history(&ops)?;
        let tombstones: Vec<Stamp> = entries
            .iter()
            .filter_map(|e| match e { Entry::Tombstone { stamp, .. } => Some(*stamp), Entry::Live(_) => None })
            .collect();
        let merged = fold(&entries)?;
        match (tombstones.iter().max(), merged) {
            (Some(max), Some(Entry::Tombstone { stamp, .. })) => prop_assert_eq!(stamp, *max),
            (None, Some(Entry::Live(_))) => {}
            (expected, got) => prop_assert!(false, "tombstone {expected:?} vs {got:?}"),
        }
    }
}

fn live(entry: &Entry) -> Option<&ItemState> {
    match entry {
        Entry::Live(s) => Some(s),
        Entry::Tombstone { .. } => None,
    }
}

fn password(state: &ItemState) -> Option<&str> {
    match &state.item.kind {
        ItemKind::Login(l) => l.password.as_ref().map(SecretText::expose),
        _ => None,
    }
}

#[test]
fn concurrent_password_edits_conflict_and_keep_loser() -> Result<()> {
    let start = ItemState::new(base(), stamp(1, 0));
    let a = start.touch(edit(&start.item, &Op::Password("a".into())), stamp(2, 1))?;
    let b = start.touch(edit(&start.item, &Op::Password("b".into())), stamp(3, 2))?;
    let out = merge(&Entry::Live(Box::new(a)), &Entry::Live(Box::new(b)))?;
    let merged = live(&out.entry).ok_or(rs_pass_sync_proto::Error::ItemMismatch)?;
    assert_eq!(password(merged), Some("b"));
    assert_eq!(out.conflicts.len(), 1);
    assert!(
        out.conflicts
            .iter()
            .all(|c| c.secret && !c.displaced_remote)
    );
    assert_eq!(out.history.len(), 1);
    Ok(())
}

#[test]
fn sequential_edit_is_not_a_conflict() -> Result<()> {
    let start = ItemState::new(base(), stamp(1, 0));
    let a = start.touch(edit(&start.item, &Op::Password("a".into())), stamp(2, 1))?;
    let b = a.touch(edit(&a.item, &Op::Password("b".into())), stamp(3, 2))?;
    let b2 = b.touch(edit(&b.item, &Op::Password("c".into())), stamp(4, 2))?;
    let out = merge(&Entry::Live(Box::new(a)), &Entry::Live(Box::new(b2)))?;
    assert_eq!(out.conflicts.len(), 0);
    assert_eq!(live(&out.entry).and_then(password), Some("c"));
    Ok(())
}

#[test]
fn edits_to_different_fields_both_survive() -> Result<()> {
    let start = ItemState::new(base(), stamp(1, 0));
    let a = start.touch(edit(&start.item, &Op::Title("New".into())), stamp(2, 1))?;
    let b = start.touch(edit(&start.item, &Op::Password("b".into())), stamp(3, 2))?;
    let out = merge(&Entry::Live(Box::new(a)), &Entry::Live(Box::new(b)))?;
    let merged = live(&out.entry).ok_or(rs_pass_sync_proto::Error::ItemMismatch)?;
    assert_eq!(merged.item.title, "New");
    assert_eq!(password(merged), Some("b"));
    assert_eq!(out.conflicts.len(), 0);
    Ok(())
}

#[test]
fn purge_beats_later_edit() -> Result<()> {
    let start = ItemState::new(base(), stamp(1, 0));
    let edited = start.touch(edit(&start.item, &Op::Title("x".into())), stamp(9, 1))?;
    let purged = Entry::Tombstone {
        id: start.item.id,
        stamp: stamp(2, 2),
    };
    let out = merge(&Entry::Live(Box::new(edited)), &purged)?;
    assert!(matches!(out.entry, Entry::Tombstone { .. }));
    assert_eq!(out.history.len(), 0);
    Ok(())
}

#[test]
fn touch_stamps_only_changed_fields() -> Result<()> {
    let start = ItemState::new(base(), stamp(1, 0));
    let next = start.touch(edit(&start.item, &Op::Favorite(true)), stamp(2, 1))?;
    assert_eq!(next.stamp(), stamp(2, 1));
    let unchanged = next.touch(next.item.clone(), stamp(3, 1))?;
    assert_eq!(unchanged.clocks, next.clocks);
    Ok(())
}

#[test]
fn edits_to_replaced_variant_are_reported_not_resurrected() -> Result<()> {
    let start = ItemState::new(base(), stamp(1, 0));
    let note = start.touch(edit(&start.item, &Op::ToNote("n".into())), stamp(2, 1))?;
    let relogin = note.touch(edit(&note.item, &Op::ToLogin("new".into())), stamp(3, 1))?;
    // Device 2 never saw the variant changes and edits the old login later.
    let stale = start.touch(edit(&start.item, &Op::Password("late".into())), stamp(4, 2))?;
    let out = merge(
        &Entry::Live(Box::new(relogin)),
        &Entry::Live(Box::new(stale)),
    )?;
    let merged = live(&out.entry).ok_or(rs_pass_sync_proto::Error::ItemMismatch)?;
    assert_eq!(password(merged), None);
    assert!(
        out.conflicts
            .iter()
            .any(|c| c.displaced_remote && c.displaced == stamp(4, 2))
    );
    // Local is unchanged by the merge; only the displaced remote version is kept.
    assert_eq!(out.history.len(), 1);
    Ok(())
}
