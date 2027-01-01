//! Direct sync over the iroh endpoint (`crate::p2p`): everything but the command layer.

use std::time::Duration;

mod group;
pub(super) mod invitation;

use crate::commands::sharing::VaultsJoined;
use rs_pass_model::VaultId;
use rs_pass_vault::{AccountPairing, Joining, P2pSettings, PairedCertificate, Vault, join_offer};
use secrecy::SecretString;
use tauri::AppHandle;
use tauri_specta::Event;

use super::{P2pOffer, P2pPairing, P2pPeer, hex};
use crate::commands::vaults::VaultSummary;
use crate::error::{CommandResult, ErrorCode, internal};
use crate::item_view::{iso, now};
use crate::native_dialog::{self, Confirm};
use crate::native_text::{tr, trf};
use crate::p2p::{JoinIntent, JoinState, OfferLease, Served, guard};
use crate::state::Session;

/// How long an offer stays valid.
const OFFER_TTL: Duration = Duration::from_mins(5);

pub(super) fn attach(
    s: &Session,
    vault: VaultId,
    relay: Option<String>,
    mdns: bool,
) -> CommandResult<()> {
    let settings = P2pSettings { relay, mdns };
    s.with_vault_id(vault, |v| Ok(v.sync_attach_p2p(&settings)?))?;
    // New settings take effect on a fresh endpoint.
    s.p2p.stop(vault);
    Ok(())
}

pub(super) fn peers(s: &Session, vault: VaultId) -> CommandResult<Vec<P2pPeer>> {
    s.with_vault_id(vault, |v| {
        Ok(v.p2p_peers()?
            .into_iter()
            .map(|p| P2pPeer {
                id: hex(&p.id),
                addrs: p.addrs,
            })
            .collect())
    })
}

pub(super) fn join_cancel(s: &Session) {
    if let Some(state) = guard(&s.p2p.joining).cancel() {
        std::thread::spawn(move || drop(state));
    }
}

pub(crate) fn join_start(s: &Session, offer: &str) -> CommandResult<String> {
    start(s, JoinIntent::Device, || connect_offer(offer))
}

pub(crate) fn member_join_start(s: &Session, offer: &str) -> CommandResult<String> {
    start(s, JoinIntent::Member, || connect_offer(offer))
}

fn connect_offer(offer: &str) -> CommandResult<Joining> {
    Ok(join_offer(offer, &P2pSettings::default().node_config())
        .map_err(rs_pass_vault::Error::from)?)
}

fn start(
    s: &Session,
    intent: JoinIntent,
    connect: impl FnOnce() -> CommandResult<Joining>,
) -> CommandResult<String> {
    let generation = match intent {
        JoinIntent::Device => s.generation(),
        JoinIntent::Member => s.with_account(|_| Ok(s.generation()))?,
    };
    let attempt = {
        let mut slot = guard(&s.p2p.joining);
        let old = slot.cancel();
        std::thread::spawn(move || drop(old));
        slot.attempt
    };
    let joining = connect()?;
    let code = joining.code();
    restore(
        s,
        JoinState {
            joining,
            intent,
            generation,
            attempt,
            package: None,
        },
    )?;
    Ok(code)
}

fn check_attempt(s: &Session, state: &JoinState) -> CommandResult<()> {
    if s.generation() != state.generation {
        return Err(ErrorCode::Locked.into());
    }
    if guard(&s.p2p.joining).attempt != state.attempt {
        return Err(ErrorCode::NotFound.into());
    }
    Ok(())
}

fn restore(s: &Session, state: JoinState) -> CommandResult<()> {
    let mut slot = guard(&s.p2p.joining);
    let error = if s.generation() != state.generation {
        Some(ErrorCode::Locked)
    } else if slot.attempt != state.attempt {
        Some(ErrorCode::NotFound)
    } else {
        None
    };
    if let Some(error) = error {
        drop(slot);
        std::thread::spawn(move || drop(state));
        return Err(error.into());
    }
    slot.state = Some(state);
    Ok(())
}

pub(crate) fn join_confirm(s: &Session) -> CommandResult<()> {
    // Taken out while waiting, so cancel and lock do not wait behind network I/O.
    let mut state = guard(&s.p2p.joining)
        .state
        .take()
        .ok_or(ErrorCode::NotFound)?;
    check_attempt(s, &state)?;
    let waited = state
        .joining
        .confirm()
        .and_then(|()| state.joining.wait_package(OFFER_TTL));
    match waited {
        Ok(package) => {
            state.package = Some(package);
            restore(s, state)
        }
        Err(e) => {
            std::thread::spawn(move || drop(state));
            Err(rs_pass_vault::Error::from(e).into())
        }
    }
}

pub(super) fn offer(s: &Session, app: &AppHandle, vault: VaultId) -> CommandResult<P2pOffer> {
    offer_for(s, app, vault, JoinIntent::Device, false)
}

pub(super) fn member_offer(
    s: &Session,
    app: &AppHandle,
    vault: VaultId,
) -> CommandResult<P2pOffer> {
    offer_for(s, app, vault, JoinIntent::Member, false)
}

pub(super) fn account_offer(
    s: &Session,
    app: &AppHandle,
    vault: VaultId,
) -> CommandResult<P2pOffer> {
    offer_for(s, app, vault, JoinIntent::Device, true)
}

fn offer_for(
    s: &Session,
    app: &AppHandle,
    vault: VaultId,
    intent: JoinIntent,
    all: bool,
) -> CommandResult<P2pOffer> {
    let generation = s.with_account(|_| Ok(s.generation()))?;
    let opened = match intent {
        JoinIntent::Device if all => open_account_offer(s, vault)?,
        JoinIntent::Device => open_offer(s, vault)?,
        JoinIntent::Member => open_member_offer(s, vault)?,
    };
    if s.generation() != generation {
        return Err(ErrorCode::Locked.into());
    }
    let offer_id = opened.offer.offer_id.clone();
    let offer = opened.offer.clone();
    let app = app.clone();
    std::thread::spawn(move || {
        use tauri::Manager as _;
        let session = app.state::<Session>();
        let outcome = wait(&session, &opened, vault, |code| {
            let _ = P2pPairing::Code {
                offer_id: offer_id.clone(),
                code: code.to_owned(),
            }
            .emit(&app);
            // Native dialog authorizes this offer's intent; a webview script cannot approve it.
            confirm_code(&app, code, intent, opened.additional.len())
                && session.generation() == generation
        });
        let event = match outcome {
            Ok(()) => P2pPairing::Paired { offer_id },
            Err(e) => P2pPairing::failed(offer_id, e),
        };
        let _ = event.emit(&app);
    });
    Ok(offer)
}

fn confirm_code(app: &AppHandle, code: &str, intent: JoinIntent, additional: usize) -> bool {
    let (title, message) = match intent {
        JoinIntent::Device if additional > 0 => (
            tr("Connect new device?", "Подключить новое устройство?"),
            trf(
                "Allow only if your other device shows this code. It gets all {} Direct vaults in this offer and your account Secret Key.\n\n{}",
                "Разрешайте, только если на вашем другом устройстве тот же код. Оно получит все хранилища Direct из приглашения ({}) и секретный ключ аккаунта.\n\n{}",
                &[&(1 + additional).to_string(), code],
            ),
        ),
        JoinIntent::Device => (
            tr("Connect new device?", "Подключить новое устройство?"),
            trf(
                "Allow only if the new device shows this code. It gets this vault and your Secret Key.\n\n{}",
                "Разрешайте, только если новое устройство показывает этот код. Оно получит это хранилище и ваш секретный ключ.\n\n{}",
                &[code],
            ),
        ),
        JoinIntent::Member => (
            tr(
                "Pair invited member?",
                "Подключить приглашённого участника?",
            ),
            trf(
                "Allow only if the invited member's device shows this code. It gets the signed membership and encrypted vault access, without your account's Secret Key. This does not invite a new member.\n\n{}",
                "Разрешайте, только если устройство приглашённого участника показывает этот код. Оно получит подписанный состав участников и зашифрованный доступ к хранилищу без секретного ключа вашего аккаунта. Нового участника это не приглашает.\n\n{}",
                &[code],
            ),
        ),
    };
    native_dialog::confirm(
        app,
        Confirm {
            title,
            message,
            allow: tr("Codes match", "Коды совпадают"),
            deny: tr("Cancel", "Отмена"),
        },
        OFFER_TTL,
    )
}

pub(crate) struct OpenOffer {
    pub served: Served,
    pub offer: P2pOffer,
    additional: Vec<(VaultId, Served)>,
    generation: u64,
    _lease: OfferLease,
}

/// Starts (or reuses) the vault's endpoint and opens a single-use offer on it.
pub(crate) fn open_offer(s: &Session, vault: VaultId) -> CommandResult<OpenOffer> {
    open_offer_for(s, vault, JoinIntent::Device, OFFER_TTL)
}

pub(crate) fn open_member_offer(s: &Session, vault: VaultId) -> CommandResult<OpenOffer> {
    open_offer_for(s, vault, JoinIntent::Member, OFFER_TTL)
}

fn open_offer_for(
    s: &Session,
    vault: VaultId,
    intent: JoinIntent,
    ttl: Duration,
) -> CommandResult<OpenOffer> {
    open_scoped(s, vault, intent, ttl, false)
}

pub(crate) fn open_account_offer(s: &Session, vault: VaultId) -> CommandResult<OpenOffer> {
    open_scoped(s, vault, JoinIntent::Device, OFFER_TTL, true)
}

fn open_scoped(
    s: &Session,
    vault: VaultId,
    intent: JoinIntent,
    ttl: Duration,
    all: bool,
) -> CommandResult<OpenOffer> {
    let generation = s.generation();
    let served = s.p2p.served(s, vault)?;
    // Node::offer replaces its pending package. Keep all intents exclusive until admission
    // finishes, so an old native dialog cannot authorize a replacement package.
    let lease = served.offer_lease()?;
    // Commit own frames first so the new device gets everything from this endpoint.
    group::refresh(s, vault)?;
    let additional = if all {
        group::siblings(s, vault)?
    } else {
        Vec::new()
    };
    let package = match intent {
        JoinIntent::Member => s.with_vault_id(vault, |v| Ok(v.member_pairing_package()?))?,
        JoinIntent::Device => {
            let key = s
                .key_store
                .load(Vault::peek_id(&s.vault_path)?)?
                .ok_or(ErrorCode::SecretKeyRequired)?;
            let snapshots = group::snapshots(s, &additional)?;
            s.with_vault_id(vault, |v| {
                if all && !v.eligible_for_device_pairing()? {
                    return Err(ErrorCode::NotMember.into());
                }
                Ok(AccountPairing::encode(
                    vault,
                    v.pairing_package(&key)?,
                    &snapshots,
                )?)
            })?
        }
    };
    let offer = served
        .node
        .offer_with_code(vault, package, ttl)
        .map_err(rs_pass_vault::Error::from)?;
    let text = offer.text().to_owned();
    let (typed_code, peer_contact) = offer.typed().ok_or(ErrorCode::PairingFailed)?;
    let qr = qr_svg(&text)?;
    let ttl_ms = i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX);
    let expires_at = iso(rs_pass_model::Timestamp(now().0.saturating_add(ttl_ms)));
    Ok(OpenOffer {
        served,
        additional,
        generation,
        _lease: lease,
        offer: P2pOffer {
            offer_id: VaultId::new_random().to_string(),
            text,
            typed_code: typed_code.to_owned(),
            peer_contact: peer_contact.to_owned(),
            qr,
            expires_at,
        },
    })
}

/// Waits for the joiner, lets `approve` compare codes, admits the new device.
pub(crate) fn wait(
    s: &Session,
    opened: &OpenOffer,
    vault: VaultId,
    approve: impl FnOnce(&str) -> bool,
) -> CommandResult<()> {
    let served = &opened.served;
    let ids: Vec<_> = opened.additional.iter().map(|(id, _)| *id).collect();
    let (_, cert) = served
        .node
        .wait_pairing(|code| {
            approve(code)
                && s.with_account(|account| {
                    if s.generation() != opened.generation {
                        return Ok(false);
                    }
                    if !ids.is_empty() {
                        for id in std::iter::once(&vault).chain(&ids) {
                            if !account
                                .vault(*id)
                                .is_some_and(|v| v.eligible_for_device_pairing().unwrap_or(false))
                            {
                                return Ok(false);
                            }
                        }
                    }
                    Ok(true)
                })
                .unwrap_or(false)
        })
        .map_err(rs_pass_vault::Error::from)?;
    let certificates = PairedCertificate::decode(vault, &ids, cert)?;
    s.with_account(|account| {
        if s.generation() != opened.generation {
            return Err(ErrorCode::Locked.into());
        }
        for cert in certificates {
            let endpoint = if cert.id == vault {
                served
            } else {
                &opened
                    .additional
                    .iter()
                    .find(|(id, _)| *id == cert.id)
                    .ok_or(ErrorCode::InvalidInput)?
                    .1
            };
            let v = account.vault(cert.id).ok_or(ErrorCode::NotFound)?;
            if !ids.is_empty() && !v.eligible_for_device_pairing()? {
                return Err(ErrorCode::NotMember.into());
            }
            v.add_paired_device(&cert.cert)?;
            endpoint.source.serve(v)?;
        }
        Ok(())
    })?;
    s.sync.request();
    Ok(())
}

fn own_attempt(s: &Session) -> CommandResult<JoinState> {
    let state = guard(&s.p2p.joining)
        .state
        .take()
        .ok_or(ErrorCode::NotFound)?;
    check_attempt(s, &state)?;
    if state.intent != JoinIntent::Device {
        return Err(ErrorCode::NotMember.into());
    }
    Ok(state)
}

pub(crate) fn join_finish(s: &Session, password: &SecretString) -> CommandResult<VaultsJoined> {
    let state = own_attempt(s)?;
    let id = state.joining.vault();
    let result = s.initialize_account(|| {
        let slot = guard(&s.p2p.joining);
        if s.generation() != state.generation || slot.attempt != state.attempt {
            return Err(ErrorCode::NotFound.into());
        }
        let bundle =
            AccountPairing::decode(id, state.package.as_deref().ok_or(ErrorCode::NotFound)?)?;
        let peer = state.joining.offerer();
        let settings = P2pSettings {
            relay: peer.relay.clone(),
            mdns: false,
        };
        let (vault, key) = Vault::join_p2p(
            bundle.primary,
            id,
            peer.clone(),
            &s.vault_path,
            password,
            &settings,
        )?;
        let mut account = crate::commands::vault::local_account(s, vault);
        let result = group::install(&mut account, &s.data_dir, id, false, &bundle.additional)?;
        inherit_url_rule(&mut account, &result.0)?;
        crate::commands::vault::remember_key(s, id, &key);
        crate::commands::biometric::password_unlocked(s, id);
        Ok((account, result))
    });
    let (report, receipt) = match result {
        Ok(out) => out,
        Err(e) => {
            if e.code == ErrorCode::WrongPassword {
                restore(s, state)?;
            }
            return Err(e);
        }
    };
    hand_back_receipt(s, id, state.joining, receipt);
    Ok(report)
}

pub(crate) fn join_vault(s: &Session) -> CommandResult<VaultSummary> {
    let (id, _) = join_existing(s)?;
    s.with_account(|a| {
        let personal = a.personal_id() == id;
        crate::commands::vaults::summary(a.vault(id).ok_or(ErrorCode::NotFound)?, personal)
    })
}

pub(crate) fn join_vaults(s: &Session) -> CommandResult<VaultsJoined> {
    Ok(join_existing(s)?.1)
}

fn join_existing(s: &Session) -> CommandResult<(VaultId, VaultsJoined)> {
    let state = own_attempt(s)?;
    let id = state.joining.vault();
    let bundle = AccountPairing::decode(id, state.package.as_deref().ok_or(ErrorCode::NotFound)?)?;
    let peer = state.joining.offerer();
    let (report, receipt) = s.with_account(|a| {
        let slot = guard(&s.p2p.joining);
        if s.generation() != state.generation || slot.attempt != state.attempt {
            return Err(ErrorCode::NotFound.into());
        }
        let present = if let Some(v) = a.vault(id) {
            if bundle.additional.is_empty() {
                return Err(ErrorCode::AlreadyInitialized.into());
            }
            v.reconnect_p2p(bundle.primary, peer.clone())?;
            true
        } else {
            let settings = P2pSettings {
                relay: peer.relay.clone(),
                mdns: false,
            };
            let path = rs_pass_vault::vault_path_in(&s.data_dir, id);
            let v = a.anchor().join_p2p_shared(
                a.kek(),
                bundle.primary,
                id,
                peer.clone(),
                &path,
                &settings,
            )?;
            a.add(v);
            false
        };
        let result = group::install(a, &s.data_dir, id, present, &bundle.additional)?;
        inherit_url_rule(a, &result.0)?;
        Ok(result)
    })?;
    hand_back_receipt(s, id, state.joining, receipt);
    Ok((id, report))
}

/// Apply only to newly installed siblings, never to the anchor or reconnected files.
fn inherit_url_rule(
    account: &mut crate::state::Account,
    report: &VaultsJoined,
) -> CommandResult<()> {
    let rule = account.anchor().default_url_rule()?;
    for joined in &report.joined {
        let id = crate::item_view::parse_vault_id(&joined.id)?;
        if id != account.personal_id() {
            account
                .vault(id)
                .ok_or(ErrorCode::NotFound)?
                .set_default_url_rule(rule)?;
        }
    }
    Ok(())
}

/// Invited member: preserve the recipient's unlocked account block and open only its wrap.
pub(crate) fn join_member(s: &Session) -> CommandResult<VaultSummary> {
    let state = guard(&s.p2p.joining)
        .state
        .take()
        .ok_or(ErrorCode::NotFound)?;
    if state.intent != JoinIntent::Member {
        return Err(ErrorCode::NotMember.into());
    }
    let package = state.package.as_ref().ok_or(ErrorCode::NotFound)?;
    let id = state.joining.vault();
    let settings = P2pSettings {
        relay: state.joining.offerer().relay.clone(),
        mdns: false,
    };
    let offerer = state.joining.offerer().clone();
    let joined = crate::commands::sharing::join(s, id, |account, kek, path| {
        // sharing::join holds the account lock. Keep cancellation serialized with the local
        // creation, and recheck generation here so a new unlock never inherits an old offer.
        let slot = guard(&s.p2p.joining);
        if s.generation() != state.generation || slot.attempt != state.attempt {
            return Err(rs_pass_vault::Error::NotMember);
        }
        account.join_p2p_member(kek, package, id, offerer, path, &settings)
    });
    match joined {
        Ok(summary) => {
            hand_back(s, id, state.joining)?;
            Ok(summary)
        }
        Err(e) => {
            std::thread::spawn(move || drop(state));
            Err(e)
        }
    }
}

/// The new device's certificate goes back to the offering device, with this device's running
/// endpoint, so the other one can pull from it at once (no LAN discovery or relay needed).
fn hand_back(s: &Session, id: VaultId, joining: Joining) -> CommandResult<()> {
    let cert = s.with_vault_id(id, |v| Ok(v.own_cert_cbor()?))?;
    hand_back_receipt(s, id, joining, cert);
    Ok(())
}

fn hand_back_receipt(s: &Session, id: VaultId, joining: Joining, cert: Vec<u8>) {
    let addr = s.p2p.served(s, id).and_then(|served| {
        s.with_vault_id(id, |v| Ok(served.source.serve(v)?))?;
        Ok(served.node.addr())
    });
    std::thread::spawn(move || {
        let sent = match &addr {
            Ok(addr) => joining.send_cert_from(cert, addr),
            Err(_) => joining.send_cert(cert),
        };
        if sent.is_err() {
            tracing::warn!(
                "certificate not handed back; the other device admits this one on its next sync"
            );
        }
    });
}

/// Uppercase base32 fits the QR alphanumeric mode (5.5 instead of 8 bits per character; offers
/// are parsed case-insensitively), and low error correction is enough for a screen: a far
/// smaller, easier to scan code.
fn qr_code(text: &str) -> Result<qrcode::QrCode, qrcode::types::QrError> {
    qrcode::QrCode::with_error_correction_level(
        text.to_ascii_uppercase().as_bytes(),
        qrcode::EcLevel::L,
    )
}

fn qr_svg(text: &str) -> CommandResult<String> {
    use base64ct::{Base64, Encoding as _};
    use qrcode::render::svg;
    let code = qr_code(text).map_err(|e| internal(&e))?;
    let image = code
        .render::<svg::Color<'_>>()
        .min_dimensions(240, 240)
        .quiet_zone(true)
        .build();
    Ok(format!(
        "data:image/svg+xml;base64,{}",
        Base64::encode_string(image.as_bytes())
    ))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod member_tests;

#[test]
fn joined_vaults_inherit_host_without_changing_existing_vaults() -> CommandResult<()> {
    use crate::commands::tests::{PASSWORD, session};
    use crate::commands::{vault, vaults};
    use rs_pass_model::UrlRule;

    let dir = tempfile::tempdir().expect("fixture");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let existing = vaults::add(&s, "Existing")?.id.parse().expect("vault");
    let primary = vaults::add(&s, "Primary")?;
    let extra = vaults::add(&s, "Extra")?;
    let report = VaultsJoined {
        joined: vec![primary, extra],
        present: 1,
        ..VaultsJoined::default()
    };
    s.with_vault(|v| Ok(v.set_default_url_rule(UrlRule::Host)?))?;
    s.with_account(|a| {
        a.vault(existing)
            .expect("existing")
            .set_default_url_rule(UrlRule::Exact)?;
        inherit_url_rule(a, &report)?;
        assert_eq!(
            a.vault(existing).expect("existing").default_url_rule()?,
            UrlRule::Exact
        );
        for joined in report.joined {
            let v = a.vault(joined.id.parse().expect("id")).expect("joined");
            assert_eq!(v.default_url_rule()?, UrlRule::Host);
        }
        Ok(())
    })
}
