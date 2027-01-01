//! Access audit (`docs/tech/machine-secrets.md` § Access audit): one entry per log read that
//! served frames; vault owners page through them.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::Ordering;

use axum::extract::{Path, RawQuery, State};
use rs_pass_model::{DeviceId, ItemId, VaultId};
use rs_pass_sync_proto::server::{AuditEntry, AuditPage, ErrorCode};
use rs_pass_sync_proto::{DeviceCert, Payload, decode_frames};

use crate::app::{App, now_ms};
use crate::join::vault_id;
use crate::log::query_u64;
use crate::reply::{ApiError, ApiResult, Cbor};
use crate::session::{Auth, VaultJoin, vault_join};
use crate::store::Chunk;

const DEFAULT_LIMIT: u64 = 500;
const MAX_LIMIT: u64 = 5000;
/// Retention runs on insert, at most this often.
const PRUNE_EVERY_MS: u64 = 60 * 60 * 1000;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// One log read by a session.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LogFetch {
    pub(crate) auth: Auth,
    pub(crate) reader_user: Option<[u8; 16]>,
    pub(crate) ip: Option<IpAddr>,
    pub(crate) log_device: DeviceId,
    pub(crate) after: u64,
}

/// Record `fetch` if `chunk` serves frames; a failed insert fails the read (no unaudited
/// reads). Returns `chunk` unchanged.
pub(crate) async fn record(app: &App, fetch: LogFetch, mut chunk: Chunk) -> ApiResult<Chunk> {
    if chunk.frames.is_empty() {
        return Ok(chunk);
    }
    let (until, items, chunk) = if let Some(items) = chunk.items.take() {
        (chunk.until, distinct(items), chunk)
    } else {
        // Frames stored before item ids were (migration 0004): decode them.
        let (chunk, served) = tokio::task::spawn_blocking(move || {
            let served = served(&chunk.frames);
            (chunk, served)
        })
        .await
        .map_err(anyhow::Error::from)?;
        let (until, items) = served?;
        (until, items, chunk)
    };
    let now = now_ms();
    let entry = AuditEntry {
        at_ms: now,
        device_id: fetch.auth.device,
        user_id: fetch.reader_user,
        ip: fetch
            .ip
            .map_or_else(|| "unknown".to_owned(), |ip| ip.to_string()),
        log_device: fetch.log_device,
        after: fetch.after,
        until,
        items,
    };
    app.store
        .add_audit(
            fetch.auth.vault,
            entry,
            prune_before(app, now),
            app.config.audit_max_rows,
        )
        .await?;
    Ok(chunk)
}

/// Last seq and distinct record item ids of stored (verified at push) raw frames.
fn served(frames: &[u8]) -> anyhow::Result<(u64, Vec<ItemId>)> {
    let frames =
        decode_frames(frames).map_err(|e| anyhow::anyhow!("stored frames unreadable: {e}"))?;
    let until = frames.last().map_or(0, |f| f.seq);
    let items = frames.iter().filter_map(|f| match &f.payload {
        Payload::Record(signed) => Some(signed.record.id),
        _ => None,
    });
    Ok((until, distinct(items)))
}

/// First occurrence of each id, in order.
fn distinct(ids: impl IntoIterator<Item = ItemId>) -> Vec<ItemId> {
    let mut seen = HashSet::new();
    ids.into_iter().filter(|id| seen.insert(*id)).collect()
}

/// Cutoff for this insert's retention run: `None` if retention is off or ran within the hour.
fn prune_before(app: &App, now: u64) -> Option<u64> {
    let days = app.config.audit_days;
    if days == 0 {
        return None;
    }
    let last = app.audit_pruned_ms.load(Ordering::Relaxed);
    if now.saturating_sub(last) < PRUNE_EVERY_MS {
        return None;
    }
    app.audit_pruned_ms
        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
        .ok()?;
    Some(now.saturating_sub(u64::from(days).saturating_mul(DAY_MS)))
}

/// Certificate the session's device logged in with.
async fn session_cert(app: &App, auth: Auth) -> ApiResult<DeviceCert> {
    let row = app
        .store
        .device(auth.vault, auth.device)
        .await?
        .ok_or(ApiError::new(ErrorCode::Forbidden))?;
    Ok(DeviceCert::from_cbor(&row.cert)
        .map_err(|e| anyhow::anyhow!("stored certificate unreadable: {e}"))?)
}

/// `GET vaults/{vault}/audit?after=<ms>&limit=<n>`: owners only.
pub(crate) async fn page(
    State(app): State<App>,
    auth: Auth,
    Path(vault): Path<String>,
    RawQuery(query): RawQuery,
) -> ApiResult<Cbor<AuditPage>> {
    let vault = vault_id(&vault)?;
    auth.require_vault(vault)?;
    let after = query_u64(query.as_deref(), "after")?.unwrap_or(0);
    let limit = query_u64(query.as_deref(), "limit")?
        .unwrap_or(DEFAULT_LIMIT)
        .min(MAX_LIMIT);
    if !is_owner(&app, vault, auth).await? {
        return Err(ErrorCode::Forbidden.into());
    }
    let limit = u32::try_from(limit).unwrap_or(u32::MAX);
    let entries = app.store.audit(vault, after, limit).await?;
    Ok(Cbor(AuditPage { entries }))
}

pub(crate) async fn is_owner(app: &App, vault: VaultId, auth: Auth) -> ApiResult<bool> {
    let cert = session_cert(app, auth).await?;
    let VaultJoin {
        join,
        version,
        anchor,
    } = vault_join(app, vault).await?;
    if join.revocations.iter().any(|r| r.device_id == auth.device) {
        return Ok(false);
    }
    let authority = app
        .authorities
        .get_or_fold(vault, version, join, anchor)
        .await?;
    Ok(authority.is_owner(&cert))
}
