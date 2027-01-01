use rs_pass_vault::{MemberKey, join_invitation};
use tauri::Manager;

use super::{
    AppHandle, CommandResult, Confirm, ErrorCode, JoinIntent, OFFER_TTL, P2pOffer, P2pPairing,
    P2pSettings, Session, VaultId, group, iso, native_dialog, now, qr_svg, start, tr, trf,
};
use crate::commands::sharing::MemberRole;
use secrecy::SecretString;
use tauri_specta::Event;

pub(in crate::commands::sync::p2p) fn offer(
    s: &Session,
    app: &AppHandle,
    id: VaultId,
    role: MemberRole,
    password: &SecretString,
) -> CommandResult<P2pOffer> {
    let generation = s.with_account(|_| Ok(s.generation()))?;
    s.verify_password(password)?;
    s.with_vault_id(id, |v| Ok(v.check_direct_invitation()?))?;
    let served = s.p2p.served(s, id)?;
    let lease = served.offer_lease()?;
    group::refresh(s, id)?;
    let name = s.with_vault_id(id, |v| {
        if s.generation() != generation {
            return Err(ErrorCode::Locked.into());
        }
        v.check_direct_invitation()?;
        Ok(v.name()?)
    })?;
    let offer = served.node.offer_invitation(id, OFFER_TTL)?;
    let (code, peer_contact) = offer.typed().ok_or(ErrorCode::PairingFailed)?;
    let ttl_ms = i64::try_from(OFFER_TTL.as_millis()).unwrap_or(i64::MAX);
    let expires = now().0.saturating_add(ttl_ms);
    let view = P2pOffer {
        offer_id: VaultId::new_random().to_string(),
        text: offer.text().to_owned(),
        typed_code: code.to_owned(),
        peer_contact: peer_contact.to_owned(),
        qr: qr_svg(offer.text())?,
        expires_at: iso(rs_pass_model::Timestamp(expires)),
    };

    let offer_id = view.offer_id.clone();
    let app = app.clone();
    std::thread::spawn(move || {
        let _lease = lease;
        let s = app.state::<Session>();
        let issued = |key| -> CommandResult<_> {
            s.with_vault_id(id, |v| {
                if s.generation() != generation {
                    return Err(ErrorCode::Locked.into());
                }
                let package = v.issue_direct_invitation(&key, role.into())?;
                v.p2p_prepare()?;
                served.source.serve(v)?;
                s.sync.request();
                Ok(package)
            })
        };
        let joined = served.node.wait_invitation(
            |code| s.generation() == generation && approve(&app, &offer_id, &name, role, code),
            issued,
        );
        let outcome = joined.and_then(|cert| {
            s.with_vault_id(id, |v| {
                if s.generation() != generation {
                    return Err(ErrorCode::Locked.into());
                }
                v.add_paired_device(&cert)?;
                served.source.serve(v)?;
                s.sync.request();
                Ok(())
            })
        });
        let event = match outcome {
            Ok(()) => P2pPairing::Paired { offer_id },
            Err(error) => P2pPairing::failed(offer_id, error),
        };
        let _ = event.emit(&app);
    });
    Ok(view)
}

fn approve(app: &AppHandle, offer_id: &str, name: &str, role: MemberRole, code: &str) -> bool {
    let _ = P2pPairing::Code {
        offer_id: offer_id.to_owned(),
        code: code.to_owned(),
    }
    .emit(app);
    let role = match role {
        MemberRole::Owner => tr("Owner", "Владелец"),
        MemberRole::Editor => tr("Editor", "Редактор"),
        MemberRole::Viewer => tr("Viewer", "Наблюдатель"),
    };
    native_dialog::confirm(
        app,
        Confirm {
            title: tr("Invite a new member?", "Пригласить нового участника?"),
            message: trf(
                "Approve only if the person you intend to invite shows this code. This adds their account to {} with the following role: {}.\n\n{}",
                "Разрешите, только если человек, которого вы приглашаете, видит этот код. Его аккаунт получит доступ к хранилищу {} с ролью: {}.\n\n{}",
                &[name, role, code],
            ),
            allow: tr("Codes match", "Коды совпадают"),
            deny: tr("Cancel", "Отмена"),
        },
        OFFER_TTL,
    )
}

pub(in crate::commands::sync::p2p) fn join_start(
    s: &Session,
    link: &str,
    code: &str,
) -> CommandResult<String> {
    start(s, JoinIntent::Member, || {
        let member: MemberKey = s.with_vault(|v| Ok(v.member_key()))?;
        let joining = join_invitation(link, code, &member, &P2pSettings::default().node_config())?;
        s.with_account(|account| {
            if account.vault(joining.vault()).is_some()
                || rs_pass_vault::vault_path_in(&s.data_dir, joining.vault())
                    .try_exists()
                    .unwrap_or(true)
            {
                return Err(ErrorCode::AlreadyInitialized.into());
            }
            Ok(())
        })?;
        Ok(joining)
    })
}
