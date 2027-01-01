//! Roles, removal, device bounds, anchor, heads.

use rs_pass_crypto::{Purpose, SigningKey, UserKeyset};
use rs_pass_model::DeviceId;
use rs_pass_sync_proto::membership::{
    Bound, Entry, EntryHash, KeyEpoch, MemberKey, Op, Role, Wrap, succession_message,
};
use rs_pass_sync_proto::{Authority, Cursor, Payload, Result, append_frame, log_header, read_log};

use super::{Log, User};

#[test]
fn owner_adds_editor_and_rotates() -> Result<()> {
    let (a, b) = (User::new(1)?, User::new(2)?);
    let (mut log, _) = Log::new(&a)?;
    log.add(&a, log.head(), Op::Add(b.key()?, Role::Editor))?;
    let rotate = KeyEpoch {
        epoch: 2,
        wraps: vec![Wrap {
            user_id: b.id,
            vault_key: vec![7],
        }],
        index_key: vec![1],
        retired: Vec::new(),
    };
    log.add(&a, log.head(), Op::Rotate(rotate.clone()))?;
    let roster = log.roster(&a);
    assert_eq!(roster.active(&b.id).map(|m| m.role), Some(Role::Editor));
    assert_eq!(roster.keys, Some(rotate));
    assert_eq!(roster.invalid, Vec::<EntryHash>::new());
    Ok(())
}

#[test]
fn only_owners_change_membership_and_creator_stays() -> Result<()> {
    let (a, b, c) = (User::new(1)?, User::new(2)?, User::new(3)?);
    let (mut log, _) = Log::new(&a)?;
    log.add(&a, log.head(), Op::Add(b.key()?, Role::Editor))?;
    let by_editor = log.add(&b, log.head(), Op::Add(c.key()?, Role::Owner))?;
    let remove_creator = log.add(
        &b,
        log.head(),
        Op::Remove {
            user_id: a.id,
            bounds: Vec::new(),
        },
    )?;
    let roster = log.roster(&a);
    assert!(roster.member(&c.id).is_none());
    assert!(roster.active(&a.id).is_some());
    assert!(roster.invalid.contains(&by_editor) && roster.invalid.contains(&remove_creator));
    Ok(())
}

#[test]
fn removal_wins_over_concurrent_changes_of_the_removed_owner() -> Result<()> {
    let (a, b, c) = (User::new(1)?, User::new(2)?, User::new(3)?);
    let (mut log, _) = Log::new(&a)?;
    let added = log.add(&a, log.head(), Op::Add(b.key()?, Role::Owner))?;
    // Concurrent: A removes B; B adds C.
    log.add(
        &a,
        vec![added],
        Op::Remove {
            user_id: b.id,
            bounds: Vec::new(),
        },
    )?;
    let by_b = log.add(&b, vec![added], Op::Add(c.key()?, Role::Editor))?;
    let roster = log.roster(&a);
    assert!(roster.member(&b.id).is_some_and(|m| m.removed));
    assert!(roster.member(&c.id).is_none());
    assert!(roster.invalid.contains(&by_b));

    // Concurrent re-add of B does not undo the removal; a re-add after it does.
    let mut again = Log {
        vault: log.vault,
        set: log.set.clone(),
    };
    let heads = again.head();
    again.add(&a, vec![added], Op::Add(b.key()?, Role::Editor))?;
    assert!(again.roster(&a).member(&b.id).is_some_and(|m| m.removed));
    again.add(&a, heads, Op::Add(b.key()?, Role::Editor))?;
    assert!(again.roster(&a).active(&b.id).is_some());
    Ok(())
}

#[test]
fn leave_is_allowed_and_forged_entries_are_ignored() -> Result<()> {
    let (a, b, mallory) = (User::new(1)?, User::new(2)?, User::new(9)?);
    let (mut log, _) = Log::new(&a)?;
    log.add(&a, log.head(), Op::Add(b.key()?, Role::Viewer))?;
    let forged = log.add(&mallory, log.head(), Op::Add(mallory.key()?, Role::Owner))?;
    let mut fake_genesis = User::new(9)?;
    fake_genesis.id = a.id;
    let other_root = fake_genesis.sign(log.vault, Vec::new(), Op::Genesis(fake_genesis.key()?))?;
    log.set.insert(other_root)?;
    log.add(
        &b,
        log.head(),
        Op::Remove {
            user_id: b.id,
            bounds: Vec::new(),
        },
    )?;
    let roster = log.roster(&a);
    assert!(roster.member(&b.id).is_some_and(|m| m.removed));
    assert!(roster.member(&mallory.id).is_none() && roster.invalid.contains(&forged));
    assert_eq!(
        roster.active(&a.id).map(|m| m.key.public.clone()),
        Some(a.keys.public_key()?)
    );
    Ok(())
}

#[test]
fn removed_members_devices_count_only_within_bounds() -> Result<()> {
    let (a, b) = (User::new(1)?, User::new(2)?);
    let (mut log, _) = Log::new(&a)?;
    log.add(&a, log.head(), Op::Add(b.key()?, Role::Editor))?;
    let (known, later) = (DeviceId::new_random(), DeviceId::new_random());
    let key = SigningKey::generate()?;
    let bounds = vec![Bound {
        device_id: known,
        accepted_until: 4,
    }];
    log.add(
        &a,
        log.head(),
        Op::Remove {
            user_id: b.id,
            bounds,
        },
    )?;
    let roster = log.roster(&a);
    assert!(roster.certify(&b.cert(known, &key)?).is_ok());
    assert_eq!(roster.bound(known), Some(4));
    assert!(roster.certify(&b.cert(later, &key)?).is_err());
    assert!(!roster.may_write(&b.cert(known, &key)?));
    assert!(roster.may_write(&a.cert(later, &key)?));
    Ok(())
}

#[test]
fn succession_switches_key_and_bounds_old_devices() -> Result<()> {
    let a = User::new(1)?;
    let (mut log, _) = Log::new(&a)?;
    let new = UserKeyset::generate()?;
    let message = succession_message(
        log.vault,
        &a.id,
        &a.keys.signing_key().verifying_key(),
        &new.signing_key().verifying_key(),
    );
    let old_device = DeviceId::new_random();
    let device_key = SigningKey::generate()?;
    let old_cert = a.cert(old_device, &device_key)?;
    log.add(
        &a,
        log.head(),
        Op::Succession {
            key: MemberKey {
                user_id: a.id,
                public: new.public_key()?,
            },
            accepted: new.signing_key().sign(Purpose::Succession, &message),
            bounds: vec![Bound {
                device_id: old_device,
                accepted_until: 2,
            }],
        },
    )?;
    let roster = log.roster(&a);
    assert_eq!(
        roster.active(&a.id).map(|m| m.key.public.clone()),
        Some(new.public_key()?)
    );
    assert!(roster.certify(&old_cert).is_ok());
    let unbounded = a.cert(DeviceId::new_random(), &device_key)?;
    assert!(roster.certify(&unbounded).is_err());

    // A succession the new key did not accept is ignored.
    let b = User::new(2)?;
    let (mut other, _) = Log::new(&b)?;
    let bogus = other.add(
        &b,
        other.head(),
        Op::Succession {
            key: MemberKey {
                user_id: b.id,
                public: new.public_key()?,
            },
            accepted: new.signing_key().sign(Purpose::Succession, b"other"),
            bounds: Vec::new(),
        },
    )?;
    assert!(other.roster(&b).invalid.contains(&bogus));
    Ok(())
}

#[test]
fn same_epoch_twice_is_a_conflict() -> Result<()> {
    let a = User::new(1)?;
    let (mut log, root) = Log::new(&a)?;
    let epoch = |byte| KeyEpoch {
        epoch: 2,
        wraps: Vec::new(),
        index_key: vec![byte],
        retired: Vec::new(),
    };
    log.add(&a, vec![root], Op::Rotate(epoch(1)))?;
    log.add(&a, vec![root], Op::Rotate(epoch(2)))?;
    assert!(log.roster(&a).epoch_conflict);
    Ok(())
}

#[test]
fn entries_round_trip_and_ride_in_member_device_logs() -> Result<()> {
    let (a, b) = (User::new(1)?, User::new(2)?);
    let (mut log, _) = Log::new(&a)?;
    let add = log.add(&a, log.head(), Op::Add(b.key()?, Role::Editor))?;
    for entry in log.set.entries() {
        assert_eq!(&Entry::from_cbor(&entry.to_cbor()?)?, entry);
    }
    let roster = log.roster(&a);
    let (device, key) = (DeviceId::new_random(), SigningKey::generate()?);
    let entry = log
        .set
        .entries()
        .find(|e| e.hash().is_ok_and(|h| h == add))
        .cloned();
    let entry = entry.ok_or(rs_pass_sync_proto::Error::Fork)?;
    let (f1, c1) = append_frame(
        &key,
        &Cursor::START,
        log.vault,
        device,
        Payload::DeviceCert(b.cert(device, &key)?),
    )?;
    let (f2, _) = append_frame(
        &key,
        &c1,
        log.vault,
        device,
        Payload::Membership(Box::new(entry.clone())),
    )?;
    let bytes = [log_header().as_slice(), &f1, &f2].concat();
    let read = read_log(&bytes, &roster, log.vault, device, None)?;
    assert!(
        matches!(read.frames.get(1).map(|f| &f.payload), Some(Payload::Membership(e)) if **e == entry)
    );
    // The creator's key alone does not certify B's device.
    let creator = a.keys.signing_key().verifying_key();
    assert!(read_log(&bytes, &creator, log.vault, device, None).is_err());
    Ok(())
}

#[test]
fn anchor_is_the_genesis_matching_the_creator_key() -> Result<()> {
    let a = User::new(1)?;
    let (mut log, _) = Log::new(&a)?;
    let mut forger = User::new(9)?;
    forger.id = a.id;
    let fake = forger.sign(log.vault, Vec::new(), Op::Genesis(forger.key()?))?;
    log.set.insert(fake)?;
    let real = a.keys.signing_key().verifying_key();
    assert_eq!(log.set.anchor_for(log.vault, &a.id, &real), Some(real));
    let fake_key = forger.keys.signing_key().verifying_key();
    assert_eq!(
        log.set.anchor_for(log.vault, &a.id, &fake_key),
        Some(fake_key)
    );
    assert_eq!(log.set.anchor_for(log.vault, &[5; 16], &real), None);
    Ok(())
}

#[test]
fn member_key_text_round_trips_with_stable_safety_number() -> Result<()> {
    let a = User::new(1)?;
    let key = a.key()?;
    let parsed = MemberKey::parse(&key.to_text().to_uppercase())?;
    assert_eq!(parsed, key);
    let number = key.safety_number();
    assert_eq!(number.split(' ').count(), 6);
    assert!(
        number
            .split(' ')
            .all(|g| g.len() == 5 && g.bytes().all(|b| b.is_ascii_digit()))
    );
    assert_ne!(User::new(1)?.key()?.safety_number(), number);
    assert!(MemberKey::parse("rspk1-abc").is_err());
    Ok(())
}

#[test]
fn heads_skip_entries_with_missing_parents() -> Result<()> {
    let (a, b, viewer) = (User::new(1)?, User::new(2)?, User::new(3)?);
    let (mut log, _) = Log::new(&a)?;
    log.add(&a, log.head(), Op::Add(viewer.key()?, Role::Viewer))?;
    // A member pushes an entry naming a parent nobody has.
    let dangling = log.add(&viewer, vec![[0xee; 32]], Op::Add(b.key()?, Role::Owner))?;
    assert!(!log.head().contains(&dangling));
    let remove = log.add(
        &a,
        log.head(),
        Op::Remove {
            user_id: viewer.id,
            bounds: Vec::new(),
        },
    )?;
    let roster = log.roster(&a);
    assert!(!roster.invalid.contains(&remove));
    assert!(roster.member(&viewer.id).is_some_and(|m| m.removed));
    Ok(())
}

#[test]
fn own_bounds_cover_only_own_devices_and_writers_records() -> Result<()> {
    let (a, viewer, editor) = (User::new(1)?, User::new(2)?, User::new(3)?);
    let (mut log, _) = Log::new(&a)?;
    log.add(&a, log.head(), Op::Add(viewer.key()?, Role::Viewer))?;
    log.add(&a, log.head(), Op::Add(editor.key()?, Role::Editor))?;
    let key = SigningKey::generate()?;
    let (owner_dev, viewer_dev, editor_dev) = (
        DeviceId::new_random(),
        DeviceId::new_random(),
        DeviceId::new_random(),
    );
    let bound = |device_id, accepted_until| Bound {
        device_id,
        accepted_until,
    };
    // The viewer leaves, bounding the owner's device and granting its own a huge bound.
    log.add(
        &viewer,
        log.head(),
        Op::Remove {
            user_id: viewer.id,
            bounds: vec![bound(owner_dev, 0), bound(viewer_dev, u64::MAX)],
        },
    )?;
    // The editor leaves with a huge bound; an owner then removes it at what it merged.
    log.add(
        &editor,
        log.head(),
        Op::Remove {
            user_id: editor.id,
            bounds: vec![bound(editor_dev, u64::MAX)],
        },
    )?;
    log.add(
        &a,
        log.head(),
        Op::Remove {
            user_id: editor.id,
            bounds: vec![bound(editor_dev, 3)],
        },
    )?;
    let roster = log.roster(&a);
    let owner_cert = a.cert(owner_dev, &key)?;
    assert_eq!(roster.bound(owner_dev), None);
    assert!(roster.may_write_at(&owner_cert, 5));
    let viewer_cert = viewer.cert(viewer_dev, &key)?;
    assert!(roster.certify(&viewer_cert).is_ok());
    assert!(!roster.may_write_at(&viewer_cert, 1));
    let editor_cert = editor.cert(editor_dev, &key)?;
    assert!(roster.may_write_at(&editor_cert, 3));
    assert!(!roster.may_write_at(&editor_cert, 4));
    Ok(())
}

#[test]
fn many_foreign_geneses_cost_no_more_than_a_few_folds() -> Result<()> {
    let a = User::new(1)?;
    let (mut log, _) = Log::new(&a)?;
    for _ in 0..200 {
        let mut forger = User::new(9)?;
        forger.id = a.id;
        let fake = forger.sign(log.vault, Vec::new(), Op::Genesis(forger.key()?))?;
        log.set.insert(fake)?;
    }
    let real = a.keys.signing_key().verifying_key();
    let started = std::time::Instant::now();
    assert_eq!(log.set.anchor_for(log.vault, &a.id, &real), Some(real));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    Ok(())
}
