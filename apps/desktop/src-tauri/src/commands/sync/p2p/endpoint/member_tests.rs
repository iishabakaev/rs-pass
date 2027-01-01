use std::time::Duration;

use rs_pass_crypto::SecretKey;
use rs_pass_model::VaultId;
use rs_pass_vault::{P2pSettings, Role, Vault, vault_path_in};
use secrecy::SecretString;
use zeroize::Zeroizing;

use super::{
    OpenOffer, join_cancel, join_confirm, join_finish, join_member, join_vault, member_join_start,
    open_member_offer, open_offer, open_offer_for, restore, wait,
};
use crate::commands::tests::{PASSWORD, login, personal, session};
use crate::commands::{items, sync, vault, vaults};
use crate::error::{CommandResult, ErrorCode};
use crate::p2p::{JoinIntent, guard};
use crate::state::Session;

const MEMBER_PASSWORD: &str = "recipient independent password";

struct Shared {
    a: Session,
    b: Session,
    family: VaultId,
    owner_key: SecretKey,
    recipient_key: SecretKey,
    _dirs: [tempfile::TempDir; 2],
}

fn shared() -> CommandResult<Shared> {
    let dirs = [
        tempfile::tempdir().expect("owner"),
        tempfile::tempdir().expect("member"),
    ];
    let a = session(&dirs[0]);
    let b = session(&dirs[1]);
    let owner_kit = vault::create(&a, &SecretString::from(PASSWORD))?.emergency_kit;
    let member_kit = vault::create(&b, &SecretString::from(MEMBER_PASSWORD))?.emergency_kit;
    let family: VaultId = vaults::add(&a, "Family")?.id.parse().expect("id");
    let member_key = b.with_vault(|v| Ok(v.member_key()))?;
    a.with_vault_id(family, |v| {
        v.share(member_key, Role::Editor)?;
        Ok(v.sync_attach_p2p(&P2pSettings::default())?)
    })?;
    Ok(Shared {
        a,
        b,
        family,
        owner_key: SecretKey::parse(&owner_kit.secret_key)?,
        recipient_key: SecretKey::parse(&member_kit.secret_key)?,
        _dirs: dirs,
    })
}

fn bounded_offer(fixture: &Shared, intent: JoinIntent) -> CommandResult<OpenOffer> {
    open_offer_for(&fixture.a, fixture.family, intent, Duration::from_secs(30))
}

#[test]
fn invited_member_pairs_without_owner_secret_key_and_reopens_with_own_credentials()
-> CommandResult<()> {
    let fixture = shared()?;
    let Shared {
        a,
        b,
        family,
        owner_key,
        recipient_key,
        ..
    } = &fixture;
    let item = items::create_in(a, &login(Some("shared secret")), Some(&family.to_string()))?;
    // An unlocked offering account need not retain its Secret Key in the device store.
    a.key_store.forget(personal(a))?;
    let opened = bounded_offer(&fixture, JoinIntent::Member)?;
    std::thread::scope(|scope| -> CommandResult<()> {
        let (sent, received) = std::sync::mpsc::channel();
        let source = &opened;
        let offering = scope.spawn(move || {
            wait(a, source, *family, |code| {
                sent.send(code.to_owned()).expect("code");
                true
            })
        });
        let code = member_join_start(b, &opened.offer.text)?;
        join_confirm(b)?;
        let joined = join_member(b)?;
        assert_eq!(joined.id, family.to_string());
        assert!(
            joined.shared && matches!(joined.role, crate::commands::sharing::MemberRole::Editor)
        );
        offering.join().expect("offering")?;
        assert_eq!(received.recv().expect("code"), code);
        Ok(())
    })?;
    sync::sync_once(b, *family)?;
    assert_eq!(
        items::reveal(b, &item, "password")?.as_str(),
        "shared secret"
    );
    let recipient = b.with_vault(|v| Ok(v.member_key().to_text()))?;
    assert_eq!(
        b.with_vault_id(*family, |v| Ok(v.member_key().to_text()))?,
        recipient
    );
    let path = vault_path_in(&b.data_dir, *family);
    b.lock();
    let reopened = Vault::unlock(&path, &SecretString::from(MEMBER_PASSWORD), recipient_key)?;
    assert_eq!(reopened.member_key().to_text(), recipient);
    assert!(Vault::unlock(&path, &SecretString::from(PASSWORD), owner_key).is_err());
    drop(reopened);
    drop(opened);
    // Completion releases the source lease; no account Secret Key lookup is introduced.
    let next = open_member_offer(a, *family)?;
    drop(next);
    a.lock();
    Ok(())
}

#[test]
fn member_and_own_device_offers_cannot_replace_each_others_native_approval() -> CommandResult<()> {
    let fixture = shared()?;
    let first = bounded_offer(&fixture, JoinIntent::Member)?;
    assert_eq!(
        open_offer(&fixture.a, fixture.family)
            .err()
            .expect("busy")
            .code,
        ErrorCode::PairingFailed
    );
    assert_eq!(
        open_member_offer(&fixture.a, fixture.family)
            .err()
            .expect("busy")
            .code,
        ErrorCode::PairingFailed
    );
    let first_id = first.offer.offer_id.clone();
    drop(first);
    let second = bounded_offer(&fixture, JoinIntent::Device)?;
    assert_ne!(first_id, second.offer.offer_id);
    assert_eq!(
        open_member_offer(&fixture.a, fixture.family)
            .err()
            .expect("busy")
            .code,
        ErrorCode::PairingFailed
    );
    drop(second);
    let third = bounded_offer(&fixture, JoinIntent::Member)?;
    assert_ne!(first_id, third.offer.offer_id);
    fixture.a.lock();
    fixture.b.lock();
    Ok(())
}

#[test]
fn explicit_member_route_refuses_own_device_package_before_creating_a_file() -> CommandResult<()> {
    let fixture = shared()?;
    let opened = bounded_offer(&fixture, JoinIntent::Device)?;
    member_join_start(&fixture.b, &opened.offer.text)?;
    let package = fixture.a.with_vault_id(fixture.family, |v| {
        Ok(v.pairing_package(&fixture.owner_key)?)
    })?;
    // Inject the already authenticated package: this test exercises the adapter's final route.
    guard(&fixture.b.p2p.joining)
        .state
        .as_mut()
        .expect("joining")
        .package = Some(package);
    assert_eq!(
        join_member(&fixture.b).unwrap_err().code,
        ErrorCode::NotMember
    );
    assert!(!vault_path_in(&fixture.b.data_dir, fixture.family).exists());
    fixture.a.lock();
    fixture.b.lock();
    Ok(())
}

#[test]
fn member_attempt_cannot_use_legacy_finish_routes_or_survive_cancel_lock_or_replacement()
-> CommandResult<()> {
    let fixture = shared()?;
    let opened = bounded_offer(&fixture, JoinIntent::Member)?;
    member_join_start(&fixture.b, &opened.offer.text)?;
    assert_eq!(
        join_vault(&fixture.b).unwrap_err().code,
        ErrorCode::NotMember
    );
    drop(opened);
    let opened = bounded_offer(&fixture, JoinIntent::Member)?;
    member_join_start(&fixture.b, &opened.offer.text)?;
    assert_eq!(
        join_finish(&fixture.b, &SecretString::from(PASSWORD))
            .unwrap_err()
            .code,
        ErrorCode::NotMember
    );
    drop(opened);
    for invalidation in [0, 1, 2] {
        let opened = bounded_offer(&fixture, JoinIntent::Member)?;
        let entry = Zeroizing::new(format!(
            "{}@{}",
            opened.offer.typed_code, opened.offer.peer_contact
        ));
        member_join_start(&fixture.b, &entry)?;
        // Confirmation temporarily owns this state while awaiting the peer's native approval.
        let state = guard(&fixture.b.p2p.joining)
            .state
            .take()
            .expect("in flight");
        match invalidation {
            0 => join_cancel(&fixture.b),
            1 => {
                fixture.b.lock();
                vault::unlock(&fixture.b, &SecretString::from(MEMBER_PASSWORD), None)?;
            }
            _ => {
                drop(opened);
                let replacement = bounded_offer(&fixture, JoinIntent::Member)?;
                member_join_start(&fixture.b, &replacement.offer.text)?;
                assert!(restore(&fixture.b, state).is_err());
                assert!(
                    guard(&fixture.b.p2p.joining).state.is_some(),
                    "new attempt kept"
                );
                join_cancel(&fixture.b);
                continue;
            }
        }
        assert!(restore(&fixture.b, state).is_err());
        assert!(
            guard(&fixture.b.p2p.joining).state.is_none(),
            "old confirmation never restored"
        );
    }
    fixture.b.lock();
    assert_eq!(
        member_join_start(&fixture.b, "invalid offer")
            .unwrap_err()
            .code,
        ErrorCode::Locked
    );
    fixture.a.lock();
    Ok(())
}
