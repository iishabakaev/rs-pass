//! `PUT/GET vaults/{vault}/join`: create the vault, or replace its join file without
//! rolling back the key epoch or dropping revocations or membership entries
//! (`docs/tech/sharing.md` § Server ACL).

use std::collections::HashSet;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use rs_pass_crypto::VerifyingKey;
use rs_pass_model::VaultId;
use rs_pass_sync_proto::membership::{Membership, Role, Roster};
use rs_pass_sync_proto::server::ErrorCode;
use rs_pass_sync_proto::{Authority as _, DeviceRevocation, JoinInfo};

use crate::acl::{MAX_ENTRIES, create_anchor, membership};

/// Largest join file body (`docs/tech/sharing.md` § Server ACL).
pub(crate) const JOIN_BODY_LIMIT: usize = 4 * 1024 * 1024;
use crate::app::App;
use crate::relay_policy::{self, Access, MemberIdentity, authorize};
use crate::reply::{ApiError, ApiResult, cbor_bytes, read_body};
use crate::store::{CreateVault, ReplaceJoin, StoredJoin};

pub(crate) fn vault_id(raw: &str) -> ApiResult<VaultId> {
    raw.parse().map_err(|_| ApiError::new(ErrorCode::NotFound))
}

pub(crate) async fn get_join(
    State(app): State<App>,
    Path(vault): Path<String>,
) -> ApiResult<Response> {
    let vault = vault_id(&vault)?;
    authorize(&app, Access::Bootstrap(vault)).await?;
    let join = app
        .store
        .join(vault)
        .await?
        .ok_or(ApiError::new(ErrorCode::NotFound))?;
    Ok(cbor_bytes(StatusCode::OK, join.bytes))
}

/// `DELETE vaults/{vault}`: an owner device removes the vault and all its data. Other
/// members' devices get `404` on their next sync; their local copies stay.
pub(crate) async fn delete_vault(
    State(app): State<App>,
    auth: crate::session::Auth,
    Path(vault): Path<String>,
) -> ApiResult<StatusCode> {
    let vault = vault_id(&vault)?;
    auth.require_vault(vault)?;
    if !crate::audit::is_owner(&app, vault, auth).await? {
        return Err(ErrorCode::Forbidden.into());
    }
    if !app.store.delete_vault(vault).await? {
        return Err(ErrorCode::NotFound.into());
    }
    // Join versions restart at 1 if the id is stored again.
    app.authorities.forget(vault);
    relay_policy::release(&app, vault).await?;
    tracing::info!(%vault, "vault deleted by owner");
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn put_join(
    State(app): State<App>,
    Path(vault): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<StatusCode> {
    let vault = vault_id(&vault)?;
    // Unauthenticated: far below the push limit (1024 entries fit easily).
    let limit = app.config.max_body_bytes.min(JOIN_BODY_LIMIT);
    let bytes = read_body(body, limit).await?.to_vec();
    let join = parse(&bytes)?;
    match app.store.join(vault).await? {
        None => create(&app, vault, join, bytes, &headers).await,
        Some(stored) => replace(&app, vault, join, bytes, stored).await,
    }
}

pub(crate) fn parse(bytes: &[u8]) -> ApiResult<JoinInfo> {
    let join = JoinInfo::from_cbor(bytes).map_err(|_| ApiError::new(ErrorCode::Invalid))?;
    if join.entries.len() > MAX_ENTRIES {
        return Err(ErrorCode::TooLarge.into());
    }
    Ok(join)
}

async fn create(
    app: &App,
    vault: VaultId,
    join: JoinInfo,
    bytes: Vec<u8>,
    headers: &HeaderMap,
) -> ApiResult<StatusCode> {
    crate::registration::authorize(app, headers).await?;
    let creator = MemberIdentity::new(join.user_id, join.user_public.signing());
    if app.policy.is_some() && join.signer.is_some() {
        return Err(ErrorCode::Forbidden.into());
    }
    let anchor = tokio::task::spawn_blocking(move || check_create(vault, &join))
        .await
        .map_err(anyhow::Error::from)??;
    if app.policy.is_some() {
        let mut credentials = headers
            .get_all(rs_pass_sync_proto::server::REGISTRATION_HEADER)
            .iter();
        let credential = credentials
            .next()
            .and_then(|value| value.to_str().ok())
            .filter(|value| value.len() <= 256 && credentials.next().is_none())
            .ok_or(ErrorCode::RegistrationRequired)?;
        authorize(
            app,
            Access::Create {
                vault,
                creator,
                credential: credential.to_owned().into(),
            },
        )
        .await?;
    }
    let result = app
        .store
        .create_vault(
            vault,
            bytes,
            anchor,
            app.config.max_vaults,
            app.config.vault_quota_bytes,
        )
        .await;
    if matches!(&result, Err(_) | Ok(CreateVault::Limit)) {
        relay_policy::release(app, vault).await?;
    }
    match result? {
        CreateVault::Created => Ok(StatusCode::CREATED),
        CreateVault::Exists => Err(ErrorCode::JoinConflict.into()),
        CreateVault::Limit => Err(ErrorCode::Quota.into()),
    }
}

async fn replace(
    app: &App,
    vault: VaultId,
    join: JoinInfo,
    bytes: Vec<u8>,
    stored: StoredJoin,
) -> ApiResult<StatusCode> {
    let old = JoinInfo::from_cbor(&stored.bytes)
        .map_err(|e| anyhow::anyhow!("stored join file unreadable: {e}"))?;
    let stored_anchor = stored.anchor;
    let (anchor, member) =
        tokio::task::spawn_blocking(move || checked_replacement(vault, &old, stored_anchor, &join))
            .await
            .map_err(anyhow::Error::from)??;
    authorize(app, Access::Member { vault, member }).await?;
    write_replacement(app, vault, bytes, anchor, stored).await
}

pub(crate) async fn write_replacement(
    app: &App,
    vault: VaultId,
    bytes: Vec<u8>,
    anchor: Option<[u8; 32]>,
    stored: StoredJoin,
) -> ApiResult<StatusCode> {
    match app
        .store
        .replace_join(vault, bytes, anchor, stored, app.config.vault_quota_bytes)
        .await?
    {
        ReplaceJoin::Replaced => Ok(StatusCode::OK),
        ReplaceJoin::Conflict => Err(ErrorCode::JoinConflict.into()),
        ReplaceJoin::Quota => Err(ErrorCode::Quota.into()),
    }
}

fn forbidden<E>(_: E) -> ApiError {
    ApiError::new(ErrorCode::Forbidden)
}

/// New vault: signed by its own creator key (no entries), or anchored at the genesis that
/// makes fields 0, 4/5 the creator's current key. Returns the anchor to store.
fn check_create(vault: VaultId, join: &JoinInfo) -> ApiResult<Option<[u8; 32]>> {
    if join.entries.is_empty() {
        join.verify(join.user_public.signing()).map_err(forbidden)?;
        return Ok(None);
    }
    let set = membership(join)?;
    let anchor = create_anchor(&set, vault, &join.user_id, join.user_public.signing())
        .ok_or(ApiError::new(ErrorCode::JoinConflict))?;
    let roster = set.fold(vault, &anchor);
    check_signed(&roster, join)?;
    check_revocations(&roster, &[], join)?;
    Ok(Some(anchor.to_bytes()))
}

/// Replace: same creator id, nothing dropped (entries, revocations), epoch not lower, signed
/// by the creator or a current owner.
pub(crate) fn check_replace(
    vault: VaultId,
    old: &JoinInfo,
    anchor: Option<[u8; 32]>,
    new: &JoinInfo,
) -> ApiResult<Option<[u8; 32]>> {
    checked_replacement(vault, old, anchor, new).map(|(anchor, _)| anchor)
}

/// Return the signer and any new anchor.
fn checked_replacement(
    vault: VaultId,
    old: &JoinInfo,
    anchor: Option<[u8; 32]>,
    new: &JoinInfo,
) -> ApiResult<(Option<[u8; 32]>, MemberIdentity)> {
    let set = membership(new)?;
    let found = match anchor {
        Some(anchor) => {
            let anchor = VerifyingKey::from_bytes(&anchor)
                .map_err(|e| anyhow::anyhow!("stored anchor unreadable: {e}"))?;
            let roster = set.fold(vault, &anchor);
            let signer = check_signed(&roster, new)?;
            check_revocations(&roster, &old.revocations, new)?;
            (None, signer)
        }
        None => legacy_replace(vault, old, &set, new)?,
    };
    let kept: HashSet<_> = new.revocations.iter().map(|r| r.device_id).collect();
    let drops_revocation = old.revocations.iter().any(|r| !kept.contains(&r.device_id));
    let drops_entry = old.entries.iter().try_fold(false, |dropped, e| {
        e.hash()
            .map(|h| dropped || !set.contains(&h))
            .map_err(|e| anyhow::anyhow!("stored entry unreadable: {e}"))
    })?;
    if new.user_id != old.user_id || new.epoch < old.epoch || drops_revocation || drops_entry {
        return Err(ErrorCode::JoinConflict.into());
    }
    Ok(found)
}

/// Vault without an anchor: signed by the stored user key, same user key; first entries
/// must anchor at that key.
fn legacy_replace(
    vault: VaultId,
    old: &JoinInfo,
    set: &Membership,
    new: &JoinInfo,
) -> ApiResult<(Option<[u8; 32]>, MemberIdentity)> {
    if set.is_empty() {
        new.verify(old.user_public.signing()).map_err(forbidden)?;
        if new.user_public != old.user_public {
            return Err(ErrorCode::JoinConflict.into());
        }
        return Ok((
            None,
            MemberIdentity::new(new.user_id, new.user_public.signing()),
        ));
    }
    // First entries (shared, or rekeyed: the creator key may have changed by succession):
    // anchored at the stored creator key, then the membership rules. One fold: searching
    // the entries for an anchor costs a fold per genesis, and this path is unauthenticated.
    let anchor = *old.user_public.signing();
    let roster = set.fold(vault, &anchor);
    if roster.genesis_user != old.user_id {
        return Err(ErrorCode::JoinConflict.into());
    }
    let signer = check_signed(&roster, new)?;
    check_revocations(&roster, &old.revocations, new)?;
    Ok((Some(anchor.to_bytes()), signer))
}

/// Signature by the creator's current key (`signer` absent) or by the named current owner;
/// fields 0, 4/5 must be the roster's creator and its current key.
fn check_signed(roster: &Roster, join: &JoinInfo) -> ApiResult<MemberIdentity> {
    let creator = roster
        .active(&roster.genesis_user)
        .filter(|_| roster.genesis_user == join.user_id)
        .ok_or(ApiError::new(ErrorCode::JoinConflict))?;
    let key = match &join.signer {
        None => join.user_public.signing(),
        Some(user) => roster
            .active(user)
            .filter(|m| m.role == Role::Owner)
            .ok_or(ApiError::new(ErrorCode::Forbidden))?
            .key
            .public
            .signing(),
    };
    join.verify_signed_by(key).map_err(forbidden)?;
    if creator.key.public != join.user_public {
        return Err(ErrorCode::JoinConflict.into());
    }
    Ok(MemberIdentity::new(
        join.signer.unwrap_or(join.user_id),
        key,
    ))
}

/// Revocations new in `new` must be signed by a current member; stored ones stay even if
/// their signer has left since.
fn check_revocations(roster: &Roster, old: &[DeviceRevocation], new: &JoinInfo) -> ApiResult<()> {
    new.revocations
        .iter()
        .filter(|r| !old.contains(r))
        .try_for_each(|r| roster.verify_revocation(r))
        .map_err(forbidden)
}
