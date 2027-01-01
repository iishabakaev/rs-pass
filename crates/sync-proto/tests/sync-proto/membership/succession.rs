//! Key succession (rekey): epochs, conflicting successions, readmission, retired anchors.

use rs_pass_crypto::{Purpose, SigningKey, UserKeyset};
use rs_pass_model::{DeviceId, Timestamp, VaultId};
use rs_pass_sync_proto::membership::{Bound, Entry, MemberKey, Op, Role, succession_message};
use rs_pass_sync_proto::{Authority, Result};

use super::{Log, User};

/// Succession of `user` from its current keys to `new`, signed by the old key.
fn succession(user: &User, vault: VaultId, new: &UserKeyset, bounds: Vec<Bound>) -> Result<Op> {
    let message = succession_message(
        vault,
        &user.id,
        &user.keys.signing_key().verifying_key(),
        &new.signing_key().verifying_key(),
    );
    Ok(Op::Succession {
        key: MemberKey {
            user_id: user.id,
            public: new.public_key()?,
        },
        accepted: new.signing_key().sign(Purpose::Succession, &message),
        bounds,
    })
}

#[test]
fn old_key_cannot_backdate_entries_after_a_rekey() -> Result<()> {
    let (a, mallory) = (User::new(1)?, User::new(9)?);
    let (mut log, _) = Log::new(&a)?;
    let before_rekey = log.head();
    let new = UserKeyset::generate()?;
    log.add(&a, log.head(), succession(&a, log.vault, &new, Vec::new())?)?;
    // Whoever kept A's old key signs on top of the heads before the succession.
    let backdated = log.add(&a, before_rekey, Op::Add(mallory.key()?, Role::Owner))?;
    let roster = log.roster(&a);
    assert!(roster.member(&mallory.id).is_none());
    assert!(roster.invalid.contains(&backdated));
    assert_eq!(
        roster.active(&a.id).map(|m| m.key.public.clone()),
        Some(new.public_key()?)
    );
    Ok(())
}

#[test]
fn concurrent_succession_from_old_key_trusts_neither() -> Result<()> {
    let a = User::new(1)?;
    let (mut log, _) = Log::new(&a)?;
    let before_rekey = log.head();
    let (new, stolen) = (UserKeyset::generate()?, UserKeyset::generate()?);
    log.add(
        &a,
        before_rekey.clone(),
        succession(&a, log.vault, &new, Vec::new())?,
    )?;
    log.add(
        &a,
        before_rekey,
        succession(&a, log.vault, &stolen, Vec::new())?,
    )?;
    let roster = log.roster(&a);
    assert!(roster.active(&a.id).is_none());
    let device_key = SigningKey::generate()?;
    let thief = User {
        id: a.id,
        keys: stolen,
    };
    assert!(
        roster
            .certify(&thief.cert(DeviceId::new_random(), &device_key)?)
            .is_err()
    );
    assert!(
        roster
            .certify(&a.cert(DeviceId::new_random(), &device_key)?)
            .is_err()
    );
    Ok(())
}

/// `user` signs two concurrent successions from the current heads: to the real new keys and
/// to keys a thief holds. Returns both claimants.
fn conflicting_successions(log: &mut Log, user: &User) -> Result<(User, User)> {
    let before = log.head();
    let (real, stolen) = (UserKeyset::generate()?, UserKeyset::generate()?);
    log.add(
        user,
        before.clone(),
        succession(user, log.vault, &real, Vec::new())?,
    )?;
    log.add(
        user,
        before,
        succession(user, log.vault, &stolen, Vec::new())?,
    )?;
    Ok((
        User {
            id: user.id,
            keys: real,
        },
        User {
            id: user.id,
            keys: stolen,
        },
    ))
}

#[test]
fn owner_readmits_a_member_frozen_by_concurrent_successions() -> Result<()> {
    let (a, b) = (User::new(1)?, User::new(2)?);
    let (mut log, _) = Log::new(&a)?;
    log.add(&a, log.head(), Op::Add(b.key()?, Role::Editor))?;
    let (real, thief) = conflicting_successions(&mut log, &b)?;
    assert!(log.roster(&a).active(&b.id).is_none());
    // Re-adding the retired key keeps it frozen.
    log.add(&a, log.head(), Op::Add(b.key()?, Role::Editor))?;
    assert!(log.roster(&a).active(&b.id).is_none());

    log.add(&a, log.head(), Op::Add(real.key()?, Role::Editor))?;
    let roster = log.roster(&a);
    let member = roster
        .active(&b.id)
        .ok_or(rs_pass_sync_proto::Error::Signature)?;
    assert_eq!(member.key, real.key()?);
    assert_eq!(member.old_keys, vec![b.keys.signing_key().verifying_key()]);
    assert!(
        roster.rekeyed.contains(&b.id),
        "owners rotate away from the old key"
    );
    let device = SigningKey::generate()?;
    assert!(
        roster
            .certify(&real.cert(DeviceId::new_random(), &device)?)
            .is_ok()
    );
    for stale in [&b, &thief] {
        assert!(
            roster
                .certify(&stale.cert(DeviceId::new_random(), &device)?)
                .is_err()
        );
    }
    let forged = log.add(
        &thief,
        log.head(),
        Op::SetRole {
            user_id: b.id,
            role: Role::Owner,
            bounds: Vec::new(),
        },
    )?;
    assert!(log.roster(&a).invalid.contains(&forged));
    Ok(())
}

#[test]
fn second_owner_readmits_a_frozen_creator() -> Result<()> {
    let (a, b, c) = (User::new(1)?, User::new(2)?, User::new(3)?);
    let (mut log, _) = Log::new(&a)?;
    log.add(&a, log.head(), Op::Add(b.key()?, Role::Owner))?;
    let (real, _thief) = conflicting_successions(&mut log, &a)?;
    assert!(log.roster(&a).active(&a.id).is_none());
    log.add(&b, log.head(), Op::Add(real.key()?, Role::Owner))?;
    let added = log.add(&real, log.head(), Op::Add(c.key()?, Role::Viewer))?;
    let roster = log.roster(&a);
    assert_eq!(roster.genesis_user, a.id);
    assert_eq!(
        roster.active(&a.id).map(|m| m.key.clone()),
        Some(real.key()?)
    );
    assert!(roster.active(&c.id).is_some());
    assert!(!roster.invalid.contains(&added));
    assert_eq!(
        log.set
            .anchor_for(log.vault, &a.id, &real.keys.signing_key().verifying_key()),
        Some(a.keys.signing_key().verifying_key())
    );
    Ok(())
}

#[test]
fn second_genesis_under_a_retired_anchor_is_ignored() -> Result<()> {
    let a = User::new(1)?;
    let (mut log, _) = Log::new(&a)?;
    let new = UserKeyset::generate()?;
    log.add(&a, log.head(), succession(&a, log.vault, &new, Vec::new())?)?;
    let mut other = User::new(7)?;
    other.keys = UserKeyset::generate()?;
    let key = MemberKey {
        user_id: other.id,
        public: rs_pass_crypto::UserPublicKey::from_parts(
            &other.keys.public_key()?.xwing_bytes(),
            &a.keys.signing_key().verifying_key().to_bytes(),
        )?,
    };
    let forged = Entry::sign(
        a.keys.signing_key(),
        log.vault,
        Vec::new(),
        other.id,
        Op::Genesis(key),
        Timestamp(2),
    )?;
    let hash = forged.hash()?;
    log.set.insert(forged)?;
    let roster = log.roster(&a);
    assert!(roster.invalid.contains(&hash));
    assert_eq!(roster.genesis_user, a.id);
    assert!(roster.member(&other.id).is_none());
    Ok(())
}
