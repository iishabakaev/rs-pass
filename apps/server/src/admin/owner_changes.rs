//! Apply a scoped approval only under the relay's current vault authority.

use axum::extract::{Path, Query, Request, State};
use axum::http::{StatusCode, header};
use rs_pass_crypto::VerifyingKey;
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::admin::{AdminAction, AdminChange};
use rs_pass_sync_proto::membership::{KeyEpoch, Op, Role, Roster, UserId};
use rs_pass_sync_proto::server::{CONTENT_TYPE, ErrorCode};
use rs_pass_sync_proto::{DeviceCert, JoinInfo};
use serde::Deserialize;

use super::Operator;
use crate::acl::{VaultAuthority, membership};
use crate::app::App;
use crate::join::{JOIN_BODY_LIMIT, check_replace, parse, write_replacement};
use crate::reply::{ApiError, ApiResult, read_body};

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Selection {
    RevokeDevice,
    GrantService,
    SetServiceRole,
    RemoveService,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum SelectedRole {
    Owner,
    Editor,
    Viewer,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct QueryRole {
    role: Option<SelectedRole>,
}

impl Selection {
    fn action(self, role: Option<SelectedRole>) -> ApiResult<AdminAction> {
        let role = role.map(|value| match value {
            SelectedRole::Owner => Role::Owner,
            SelectedRole::Editor => Role::Editor,
            SelectedRole::Viewer => Role::Viewer,
        });
        Ok(match (self, role) {
            (Self::RevokeDevice, None) => AdminAction::RevokeDevice,
            (Self::RemoveService, None) => AdminAction::RemoveService,
            (Self::GrantService, Some(role)) => AdminAction::GrantService(role),
            (Self::SetServiceRole, Some(role)) => AdminAction::SetServiceRole(role),
            _ => return Err(ErrorCode::Invalid.into()),
        })
    }
}

pub(super) async fn apply(
    State(app): State<App>,
    _operator: Operator,
    Path((vault, device, selection)): Path<(String, String, Selection)>,
    Query(role): Query<QueryRole>,
    request: Request,
) -> ApiResult<StatusCode> {
    let vault: VaultId = vault.parse().map_err(|_| invalid())?;
    let device: DeviceId = device.parse().map_err(|_| invalid())?;
    let action = selection.action(role.role)?;
    if request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        != Some(CONTENT_TYPE)
    {
        return Err(invalid());
    }
    let limit = app.config.max_body_bytes.min(JOIN_BODY_LIMIT + 64 * 1024);
    let bytes = read_body(request.into_body(), limit).await?;
    let (change, signature) = AdminChange::decode(&bytes).map_err(|_| invalid())?;
    if (change.vault, change.device, change.action) != (vault, device, action) {
        return Err(invalid());
    }
    if change.join.len() > JOIN_BODY_LIMIT {
        return Err(ErrorCode::TooLarge.into());
    }
    let stored = app
        .store
        .join(vault)
        .await?
        .ok_or(ApiError::new(ErrorCode::NotFound))?;
    let old = JoinInfo::from_cbor(&stored.bytes)
        .map_err(|_| anyhow::anyhow!("stored join file unreadable"))?;
    let cert = match action {
        AdminAction::GrantService(_) => change.certificate.clone().ok_or_else(invalid)?,
        _ if change.certificate.is_some() => return Err(invalid()),
        _ => {
            app.store
                .device(vault, device)
                .await?
                .ok_or(ApiError::new(ErrorCode::NotFound))?
                .cert
        }
    };
    let previous_anchor = stored.anchor;
    let (bytes, anchor) = tokio::task::spawn_blocking(move || {
        let authority = VaultAuthority::new(vault, &old, previous_anchor)?;
        let key = owner_key(&authority, &old, &change.owner).ok_or_else(forbidden)?;
        change.verify(key, &signature).map_err(|_| forbidden())?;
        if AdminChange::base_digest(&old).map_err(|_| invalid())? != change.base {
            return Err(ErrorCode::JoinConflict.into());
        }
        let new = parse(&change.join)?;
        let anchor = check_replace(vault, &old, previous_anchor, &new)?;
        let target = DeviceCert::from_cbor(&cert).map_err(|_| invalid())?;
        if target.device_id != device || new.signer.unwrap_or(new.user_id) != change.owner {
            return Err(forbidden());
        }
        new.verify_signed_by(key).map_err(|_| forbidden())?;
        let final_authority = VaultAuthority::new(vault, &new, previous_anchor.or(anchor))?;
        check_scope(
            &change,
            key,
            &old,
            &new,
            &authority,
            &final_authority,
            &target,
        )?;
        Ok((change.join, anchor))
    })
    .await
    .map_err(anyhow::Error::from)??;
    write_replacement(&app, vault, bytes, anchor, stored).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn owner_key<'a>(
    authority: &'a VaultAuthority,
    join: &JoinInfo,
    owner: &UserId,
) -> Option<&'a VerifyingKey> {
    match authority {
        VaultAuthority::Key(key) if owner == &join.user_id => Some(key),
        VaultAuthority::Roster(roster) => roster
            .active(owner)
            .filter(|member| member.role == Role::Owner)
            .map(|member| member.key.public.signing()),
        VaultAuthority::Key(_) => None,
    }
}

fn check_scope(
    change: &AdminChange,
    owner_key: &VerifyingKey,
    old: &JoinInfo,
    new: &JoinInfo,
    before: &VaultAuthority,
    after: &VaultAuthority,
    device: &DeviceCert,
) -> ApiResult<()> {
    let rotating = !matches!(change.action, AdminAction::SetServiceRole(_));
    let expected_epoch = old.epoch.checked_add(u32::from(rotating));
    if Some(new.epoch) != expected_epoch
        || new.salt != old.salt
        || new.kdf != old.kdf
        || new.user_public != old.user_public
        || new.wrapped_keyset != old.wrapped_keyset
        || new.checkpoint != old.checkpoint
        || new.checkpoint_acks != old.checkpoint_acks
        || !rotating
            && (new.wrapped_vault_key != old.wrapped_vault_key
                || new.wrapped_index_key != old.wrapped_index_key
                || new.retired != old.retired)
    {
        return Err(forbidden());
    }
    let added_revocations: Vec<_> = new
        .revocations
        .iter()
        .filter(|r| !old.revocations.contains(r))
        .collect();
    if old.revocations.iter().any(|r| !new.revocations.contains(r)) {
        return Err(forbidden());
    }
    let member = if change.action == AdminAction::RevokeDevice {
        let [revocation] = added_revocations.as_slice() else {
            return Err(forbidden());
        };
        if new.revocations.len() != old.revocations.len() + 1
            || revocation.device_id != change.device
            || old.revocations.iter().any(|r| r.device_id == change.device)
        {
            return Err(forbidden());
        }
        revocation.verify(owner_key).map_err(|_| forbidden())?;
        None
    } else {
        if !added_revocations.is_empty() || new.revocations.len() != old.revocations.len() {
            return Err(forbidden());
        }
        Some(check_service(change, before, after, device)?)
    };
    check_entries(change, old, new, after, member, rotating)
}

fn check_service(
    change: &AdminChange,
    before: &VaultAuthority,
    after: &VaultAuthority,
    device: &DeviceCert,
) -> ApiResult<UserId> {
    let id = device
        .user_id
        .filter(|id| id != &change.owner)
        .ok_or_else(forbidden)?;
    let VaultAuthority::Roster(after) = after else {
        return Err(forbidden());
    };
    if device.platform.as_deref() != Some("service")
        || id == after.genesis_user
        || after.epoch_conflict
    {
        return Err(forbidden());
    }
    let earlier = match before {
        VaultAuthority::Roster(before) => before.active(&id),
        VaultAuthority::Key(_) => None,
    };
    let later = after.member(&id).ok_or_else(forbidden)?;
    let service_key = later.key.public.signing();
    device.verify(service_key).map_err(|_| forbidden())?;
    let allowed = match change.action {
        AdminAction::GrantService(role) => {
            earlier.is_none() && !later.removed && later.role == role
        }
        AdminAction::SetServiceRole(role) => {
            earlier.is_some() && !later.removed && later.role == role
        }
        AdminAction::RemoveService => earlier.is_some() && later.removed,
        AdminAction::RevokeDevice => false,
    };
    if !allowed {
        return Err(forbidden());
    }
    Ok(id)
}

fn check_entries(
    change: &AdminChange,
    old: &JoinInfo,
    new: &JoinInfo,
    authority: &VaultAuthority,
    member: Option<UserId>,
    rotating: bool,
) -> ApiResult<()> {
    let previous = membership(old)?;
    let starts_membership = old.entries.is_empty() && rotating;
    let mut counts = [0; 4]; // genesis, initial keys, target membership change, key rotation
    for entry in &new.entries {
        let hash = entry.hash().map_err(|_| invalid())?;
        if previous.contains(&hash) {
            continue;
        }
        if entry.signer != change.owner || entry.vault_id != change.vault {
            return Err(forbidden());
        }
        let slot = match (&entry.op, change.action) {
            (Op::Genesis(key), _) if starts_membership && key.user_id == old.user_id => 0,
            (Op::Rotate(keys), _)
                if starts_membership
                    && keys.epoch == old.epoch
                    && keys.wraps.len() == 1
                    && keys.wrap_for(&old.user_id).is_some() =>
            {
                1
            }
            (Op::Add(key, role), AdminAction::GrantService(selected))
                if Some(key.user_id) == member && *role == selected =>
            {
                2
            }
            (
                Op::SetRole {
                    user_id,
                    role,
                    bounds,
                },
                AdminAction::SetServiceRole(selected),
            ) if Some(*user_id) == member
                && *role == selected
                && bounds.iter().all(|bound| bound.device_id == change.device) =>
            {
                2
            }
            (Op::Remove { user_id, bounds }, AdminAction::RemoveService)
                if Some(*user_id) == member
                    && bounds.iter().all(|bound| bound.device_id == change.device) =>
            {
                2
            }
            (Op::Rotate(keys), _) if rotating && keys.epoch == new.epoch => {
                let VaultAuthority::Roster(roster) = authority else {
                    return Err(forbidden());
                };
                if !rotation_matches(keys, roster, new) {
                    return Err(forbidden());
                }
                3
            }
            _ => return Err(forbidden()),
        };
        if let VaultAuthority::Roster(roster) = authority
            && (roster.invalid.contains(&hash) || roster.epoch_conflict)
        {
            return Err(forbidden());
        }
        counts[slot] += 1;
    }
    let started = usize::from(starts_membership);
    let rotated_members = rotating && matches!(authority, VaultAuthority::Roster(_));
    if counts
        != [
            started,
            started,
            usize::from(member.is_some()),
            usize::from(rotated_members),
        ]
    {
        return Err(forbidden());
    }
    Ok(())
}

fn rotation_matches(keys: &KeyEpoch, roster: &Roster, join: &JoinInfo) -> bool {
    let mut active = roster.members.values().filter(|member| !member.removed);
    keys.wraps.len() == active.clone().count()
        && active.all(|member| keys.wrap_for(&member.key.user_id).is_some())
        && (join.signer.is_none()
            || keys.wrap_for(&join.user_id) == Some(join.wrapped_vault_key.as_slice()))
        && keys.index_key == join.wrapped_index_key
        && keys.retired == join.retired
}

fn invalid() -> ApiError {
    ErrorCode::Invalid.into()
}

fn forbidden() -> ApiError {
    ErrorCode::Forbidden.into()
}
