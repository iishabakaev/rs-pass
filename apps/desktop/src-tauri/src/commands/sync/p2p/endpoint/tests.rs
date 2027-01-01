#[test]
fn offer_qr_codes_use_the_alphanumeric_mode() {
    let offer = format!("rspair1-{}", "abcdefghijklmnopqrstuvwxyz234567".repeat(16));
    let small = super::qr_code(&offer).expect("qr").width();
    let bytes = qrcode::QrCode::new(offer.as_bytes()).expect("qr").width();
    assert!(small + 16 <= bytes, "{small} vs {bytes} modules");
}

use rs_pass_model::VaultId;
use rs_pass_vault::P2pSettings;
use secrecy::SecretString;
use zeroize::Zeroizing;

use super::{join_confirm, join_finish, join_start, join_vault, open_offer, wait};
use crate::commands::tests::{PASSWORD, login, session};
use crate::commands::{items, sync, vault, vaults};
use crate::error::CommandResult;
use crate::state::Session;

/// A offers `vault`; B connects and both accept the code; `finish` completes B's side.
fn pair<T>(
    a: &Session,
    b: &Session,
    vault: VaultId,
    finish: impl FnOnce(&Session) -> CommandResult<T>,
) -> CommandResult<T> {
    let opened = open_offer(a, vault)?;
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| wait(a, &opened, vault, |_| true));
        join_start(b, &opened.offer.text)?;
        join_confirm(b)?;
        let out = finish(b)?;
        waiting.join().expect("offer thread")?;
        Ok(out)
    })
}

/// Field `password` of item `id` on `b` once a sync of `vault` brings it (5 s at most).
fn reveal_after_sync(b: &Session, vault: VaultId, id: &str) -> Option<Zeroizing<String>> {
    for _ in 0..20 {
        if sync::sync_once(b, vault).is_ok()
            && let Ok(revealed) = items::reveal(b, id, "password")
        {
            return Some(revealed);
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    None
}

/// Whether syncing `vault` on `a` lists `peer` with a direct address (5 s at most).
fn learns_address(a: &Session, vault: VaultId, peer: [u8; 32]) -> CommandResult<bool> {
    for _ in 0..20 {
        sync::sync_once(a, vault)?;
        let peers = a.with_vault_id(vault, |v| Ok(v.p2p_peers()?))?;
        if peers.iter().any(|p| p.id == peer && !p.addrs.is_empty()) {
            return Ok(true);
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    Ok(false)
}

#[test]
fn a_further_vault_pairs_into_the_unlocked_account_without_password() -> CommandResult<()> {
    let (a_dir, b_dir) = (
        tempfile::tempdir().expect("a"),
        tempfile::tempdir().expect("b"),
    );
    let pw = SecretString::from(PASSWORD);
    let (a, b) = (session(&a_dir), session(&b_dir));
    vault::create(&a, &pw)?;
    let mine = a.with_vault(|v| Ok(v.id()))?;
    a.with_vault(|v| Ok(v.sync_attach_p2p(&P2pSettings::default())?))?;
    pair(&a, &b, mine, |b| join_finish(b, &pw))?;

    let work = vaults::add(&a, "Work")?.id;
    let id = items::create_in(&a, &login(Some("w0rk")), Some(&work))?;
    let work: VaultId = work.parse().expect("id");
    a.with_vault_id(work, |v| Ok(v.sync_attach_p2p(&P2pSettings::default())?))?;
    let joined = pair(&a, &b, work, join_vault)?;
    assert_eq!(joined.id, work.to_string());
    assert_eq!(b.with_account(|acc| Ok(acc.vaults().len()))?, 2);

    let revealed = reveal_after_sync(&b, work, &id);
    assert_eq!(revealed.as_deref().map(String::as_str), Some("w0rk"));
    a.lock();
    b.lock();
    Ok(())
}

#[test]
fn new_device_pairs_from_an_offer_and_syncs_directly() -> CommandResult<()> {
    let (a_dir, b_dir) = (
        tempfile::tempdir().expect("a"),
        tempfile::tempdir().expect("b"),
    );
    let pw = SecretString::from(PASSWORD);
    let a = session(&a_dir);
    vault::create(&a, &pw)?;
    let id = items::create(&a, &login(Some("s3cret")))?;
    let mine = a.with_vault(|v| Ok(v.id()))?;
    a.with_vault(|v| Ok(v.sync_attach_p2p(&P2pSettings::default())?))?;
    let opened = open_offer(&a, mine)?;
    assert!(opened.offer.qr.starts_with("data:image/svg+xml;base64,"));
    assert!(opened.offer.text.starts_with("rspair1-"));

    let b = session(&b_dir);
    let codes = std::thread::scope(|scope| -> CommandResult<(String, String)> {
        let (tx, rx) = std::sync::mpsc::channel();
        let waiting = scope.spawn(|| {
            wait(&a, &opened, mine, move |code| {
                let _ = tx.send(code.to_owned());
                true
            })
        });
        let entry = zeroize::Zeroizing::new(format!(
            "{}@{}",
            opened.offer.typed_code, opened.offer.peer_contact
        ));
        let joiner_code = join_start(&b, &entry)?;
        join_confirm(&b)?;
        join_finish(&b, &pw)?;
        waiting.join().expect("offer thread")?;
        Ok((rx.recv().expect("code"), joiner_code))
    })?;
    assert_eq!(codes.0, codes.1, "both devices show the same code");

    // B reported its endpoint with the certificate: A can dial it before B ever dials A.
    let b_node = b.p2p.served(&b, mine)?.node.id();
    assert!(
        learns_address(&a, mine, b_node)?,
        "A knows B's direct address from the pairing"
    );

    // The certificate goes back on a thread: retry until A admitted B.
    let revealed = reveal_after_sync(&b, mine, &id);
    assert_eq!(revealed.as_deref().map(String::as_str), Some("s3cret"));

    a.lock();
    b.lock();
    Ok(())
}

#[test]
fn one_account_offer_joins_direct_vaults_and_retries_a_partial_install() -> CommandResult<()> {
    use crate::commands::sharing::VaultsJoined;
    use crate::error::ErrorCode;
    use std::time::Duration;

    let dirs = [
        tempfile::tempdir().expect("source"),
        tempfile::tempdir().expect("new device"),
    ];
    let (a, b) = (session(&dirs[0]), session(&dirs[1]));
    let pw = SecretString::from(PASSWORD);
    vault::create(&a, &pw)?;
    let primary = a.with_vault(|v| Ok(v.id()))?;
    let work: VaultId = vaults::add(&a, "Work")?.id.parse().expect("id");
    let family: VaultId = vaults::add(&a, "Family")?.id.parse().expect("id");
    let _ = vaults::add(&a, "Offline")?;
    for id in [primary, work, family] {
        a.with_vault_id(id, |v| Ok(v.sync_attach_p2p(&P2pSettings::default())?))?;
    }
    let item = items::create_in(&a, &login(Some("group secret")), Some(&work.to_string()))?;
    let path = rs_pass_vault::vault_path_in(&b.data_dir, family);
    std::fs::create_dir_all(path.parent().expect("vaults")).expect("sibling dir");
    std::fs::write(&path, b"occupied").expect("existing file");
    let exchange = |first| -> CommandResult<VaultsJoined> {
        let opened = super::open_scoped(
            &a,
            primary,
            crate::p2p::JoinIntent::Device,
            Duration::from_secs(20),
            true,
        )?;
        assert_eq!(opened.additional.len(), 2);
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| wait(&a, &opened, primary, |_| true));
            join_start(&b, &opened.offer.text)?;
            join_confirm(&b)?;
            let report = if first {
                assert_eq!(
                    join_finish(&b, &SecretString::from("incorrect"))
                        .unwrap_err()
                        .code,
                    ErrorCode::WrongPassword
                );
                assert!(!b.vault_path.exists());
                join_finish(&b, &pw)?
            } else {
                super::join_vaults(&b)?
            };
            waiting.join().expect("offer")?;
            Ok(report)
        })
    };
    let first = exchange(true)?;
    assert_eq!((first.joined.len(), first.failed.len()), (2, 1));
    assert_eq!(first.failed[0].vault, family.to_string());
    assert_eq!(std::fs::read(&path).expect("intact"), b"occupied");
    assert_eq!(
        reveal_after_sync(&b, work, &item)
            .as_deref()
            .map(String::as_str),
        Some("group secret")
    );
    let cert = b.with_vault_id(work, |v| Ok(v.own_cert_cbor()?))?;
    std::fs::remove_file(&path).expect("free destination");
    let retry = exchange(false)?;
    assert_eq!(retry.present, 2);
    assert_eq!(retry.joined.len(), 1);
    assert_eq!(retry.joined[0].id, family.to_string());
    assert_eq!(retry.failed, []);
    assert_eq!(cert, b.with_vault_id(work, |v| Ok(v.own_cert_cbor()?))?);
    a.lock();
    b.lock();
    Ok(())
}
