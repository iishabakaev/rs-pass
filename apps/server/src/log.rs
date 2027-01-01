//! Device logs: heads, pull after a seq, verified compare-and-append push.

mod retention;
pub(crate) use retention::prune;
pub(crate) use retention::retained_checkpoint;
mod seed;
pub(crate) use seed::seed_log;

use axum::body::Body;
use axum::extract::{Path, RawQuery, State};
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::server::{
    ErrorCode, Head, Heads, LogChunk, MirrorRequest, PushRequest, PushResponse,
};
use rs_pass_sync_proto::{
    Authority as _, Cursor, DeviceCert, JoinInfo, LogRead, Payload, continue_log, log_header,
    read_log, split_frames,
};

use crate::acl::VaultAuthority;
use crate::app::{App, ClientAddr, now_ms};
use crate::audit::LogFetch;
use crate::join::vault_id;
use crate::reply::{ApiError, ApiResult, Cbor, decode, read_body};
use crate::session::{Auth, VaultJoin, vault_join};
use crate::store::{Append, Appended, DeviceRow, MirrorAuthor, NewFrame};

/// A push verified against a join file replaced meanwhile is verified again, this often.
const JOIN_RETRIES: usize = 3;

fn ids(vault: &str, device: &str) -> ApiResult<(VaultId, DeviceId)> {
    let device = device
        .parse()
        .map_err(|_| ApiError::new(ErrorCode::NotFound))?;
    Ok((vault_id(vault)?, device))
}

pub(crate) async fn heads(
    State(app): State<App>,
    auth: Auth,
    Path(vault): Path<String>,
) -> ApiResult<Cbor<Heads>> {
    let vault = vault_id(&vault)?;
    auth.require_vault(vault)?
        .require_current_reader(&app)
        .await?;
    let heads = app.store.heads(vault).await?;
    record_sync(&app, vault).await;
    Ok(Cbor(heads))
}

pub(crate) async fn pull(
    State(app): State<App>,
    auth: Auth,
    ClientAddr(ip): ClientAddr,
    Path((vault, device)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> ApiResult<Cbor<LogChunk>> {
    let (vault, device) = ids(&vault, &device)?;
    let reader = auth
        .require_vault(vault)?
        .require_current_reader(&app)
        .await?;
    let after = query_u64(query.as_deref(), "after")?.unwrap_or(0);
    let chunk = app
        .store
        .read_chunk(vault, device, after, app.config.max_chunk_bytes)
        .await?
        .ok_or(ApiError::new(ErrorCode::NotFound))?;
    let fetch = LogFetch {
        auth,
        reader_user: reader.user_id,
        ip,
        log_device: device,
        after,
    };
    let chunk = crate::audit::record(&app, fetch, chunk).await?;
    record_sync(&app, vault).await;
    Ok(Cbor(LogChunk {
        head: chunk.head,
        first: chunk.first,
        frames: chunk.frames,
        base: chunk.base,
    }))
}

/// Integer query parameter `name=<n>` (the last one wins); `None` if absent. At most
/// `i64::MAX`: the databases store signed 64-bit integers.
pub(crate) fn query_u64(query: Option<&str>, name: &str) -> ApiResult<Option<u64>> {
    let mut found = None;
    for pair in query.unwrap_or_default().split('&') {
        if let Some((key, value)) = pair.split_once('=')
            && key == name
        {
            let n: i64 = value
                .parse()
                .ok()
                .filter(|n| *n >= 0)
                .ok_or(ApiError::new(ErrorCode::Invalid))?;
            found = Some(n.cast_unsigned());
        }
    }
    Ok(found)
}

pub(crate) async fn push(
    State(app): State<App>,
    auth: Auth,
    Path((vault, device)): Path<(String, String)>,
    body: Body,
) -> ApiResult<Cbor<PushResponse>> {
    let (vault, device) = ids(&vault, &device)?;
    if auth.require_vault(vault)?.device != device {
        return Err(ErrorCode::Forbidden.into());
    }
    let request: PushRequest = decode(&read_body(body, app.config.max_body_bytes).await?)?;
    append(&app, Target { vault, device }, request, None).await
}

/// Forward signed bytes from a different transport without assuming the author's identity.
pub(crate) async fn mirror(
    State(app): State<App>,
    auth: Auth,
    Path((vault, device)): Path<(String, String)>,
    body: Body,
) -> ApiResult<Cbor<PushResponse>> {
    let (vault, device) = ids(&vault, &device)?;
    let sender = auth.require_vault(vault)?.device;
    let request: MirrorRequest = decode(&read_body(body, app.config.max_body_bytes).await?)?;
    if request.push.frames.is_empty()
        || request.certificate.len() > crate::session::LOGIN_BODY_LIMIT
    {
        return Err(ErrorCode::Invalid.into());
    }
    let invalid = |_| ApiError::new(ErrorCode::Invalid);
    let original = DeviceCert::from_cbor(&request.certificate).map_err(invalid)?;
    if original.device_id != device {
        return Err(ErrorCode::Forbidden.into());
    }
    let author = MirrorAuthor {
        sender,
        certificate: original
            .to_cbor()
            .map_err(|_| ApiError::new(ErrorCode::Invalid))?,
        device_limit: app.config.max_devices_per_vault,
    };
    append(&app, Target { vault, device }, request.push, Some(author)).await
}

async fn append(
    app: &App,
    target: Target,
    request: PushRequest,
    mirror: Option<MirrorAuthor>,
) -> ApiResult<Cbor<PushResponse>> {
    for _ in 0..JOIN_RETRIES {
        if let Some(head) = try_push(app, target, &request, mirror.as_ref()).await? {
            record_sync(app, target.vault).await;
            return Ok(Cbor(PushResponse { head }));
        }
    }
    Err(ErrorCode::JoinConflict.into())
}

/// Observability must not turn a committed push or a successful read into a failure.
async fn record_sync(app: &App, vault: VaultId) {
    if app.store.record_sync(vault, now_ms()).await.is_err() {
        tracing::warn!(
            code = %crate::diagnostics::code::api(ErrorCode::Internal),
            "sync activity could not be recorded"
        );
    }
}

/// One verified compare-and-append; `None`: the join file was replaced meanwhile.
async fn try_push(
    app: &App,
    target: Target,
    request: &PushRequest,
    mirror: Option<&MirrorAuthor>,
) -> ApiResult<Option<Head>> {
    let Target { vault, device } = target;
    let VaultJoin {
        join,
        version: join_version,
        anchor,
    } = vault_join(app, vault).await?;
    let authority = app
        .authorities
        .get_or_fold(vault, join_version, join.clone(), anchor)
        .await?;
    let row = author_row(app, target, mirror, &join, &authority).await?;
    if row.head != request.expected {
        return Err(ApiError::diverged(row.head));
    }
    let first = if row.head.seq > 0 {
        app.store
            .first_frame(vault, device)
            .await?
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let frames = request.frames.clone();
    let forwarded = mirror.is_some();
    let (frames, head) = tokio::task::spawn_blocking(move || {
        verify(&join, &authority, target, &row, &first, &frames, forwarded)
    })
    .await
    .map_err(anyhow::Error::from)??;
    let append = Append {
        mirror: mirror.cloned(),
        vault,
        device,
        expected: request.expected,
        join_version,
        frames,
        head,
        quota: app.config.vault_quota_bytes,
    };
    match app.store.append(append).await? {
        Appended::Done => Ok(Some(head)),
        Appended::Forbidden => Err(ErrorCode::Forbidden.into()),
        Appended::Diverged(head) => Err(ApiError::diverged(head)),
        Appended::Quota => Err(ErrorCode::Quota.into()),
        Appended::JoinChanged => Ok(None),
    }
}

async fn author_row(
    app: &App,
    Target { vault, device }: Target,
    mirror: Option<&MirrorAuthor>,
    join: &JoinInfo,
    authority: &VaultAuthority,
) -> ApiResult<DeviceRow> {
    if let Some(mirror) = mirror {
        let sender = app
            .store
            .device(vault, mirror.sender)
            .await?
            .ok_or(ApiError::new(ErrorCode::Forbidden))?;
        let cert =
            DeviceCert::from_cbor(&sender.cert).map_err(|_| ApiError::new(ErrorCode::Invalid))?;
        if join
            .revocations
            .iter()
            .any(|r| r.device_id == mirror.sender)
            || cert.device_id != mirror.sender
            || !authority.may_write(&cert)
        {
            return Err(ErrorCode::Forbidden.into());
        }
    }
    match (app.store.device(vault, device).await?, mirror) {
        (Some(row), Some(m)) if !m.matches_certificate(&row.cert) => {
            Err(ErrorCode::Forbidden.into())
        }
        (Some(row), _) => Ok(row),
        (None, Some(m)) => Ok(DeviceRow {
            cert: m.certificate.clone(),
            head: Cursor::START.into(),
        }),
        (None, None) => Err(ErrorCode::NotFound.into()),
    }
}

#[derive(Debug, Clone, Copy)]
struct Target {
    vault: VaultId,
    device: DeviceId,
}

/// Check new raw frames continue the stored log: chain, signatures, frame 1 = login
/// certificate, nothing past a revocation or membership bound, records only from owners and
/// editors. Returns the frames split, with the item id of each record, and the new head.
fn verify(
    join: &JoinInfo,
    authority: &VaultAuthority,
    t: Target,
    row: &DeviceRow,
    first: &[u8],
    frames: &[u8],
    forwarded: bool,
) -> ApiResult<(Vec<NewFrame>, Head)> {
    let invalid = |_| ApiError::new(ErrorCode::Invalid);
    let login = DeviceCert::from_cbor(&row.cert)
        .map_err(|e| anyhow::anyhow!("stored certificate unreadable: {e}"))?;
    // Member removed (and no bound) or replaced since login.
    authority
        .certify(&login)
        .map_err(|_| ApiError::new(ErrorCode::Forbidden))?;
    let read = read_new(authority, t, row, &login, first, frames)?;
    check_bounds(join, authority, &login, &read, forwarded)?;
    let raw = split_frames(frames).map_err(invalid)?;
    if raw.len() != read.frames.len() {
        return Err(anyhow::anyhow!("split and read frame counts differ").into());
    }
    let frames = raw
        .into_iter()
        .zip(&read.frames)
        .map(|(bytes, frame)| NewFrame {
            bytes: bytes.to_vec(),
            item: match &frame.payload {
                Payload::Record(signed) => Some(signed.record.id),
                _ => None,
            },
        })
        .collect();
    Ok((frames, read.cursor.into()))
}

/// Reads `frames` as the continuation of the stored log (`first`: its first frame); a new log
/// must start with the `login` certificate.
fn read_new(
    authority: &VaultAuthority,
    t: Target,
    row: &DeviceRow,
    login: &DeviceCert,
    first: &[u8],
    frames: &[u8],
) -> ApiResult<LogRead> {
    let invalid = |_| ApiError::new(ErrorCode::Invalid);
    if row.head.seq > 0 {
        let known = Cursor::from(row.head);
        return continue_log(first, frames, authority, t.vault, t.device, &known).map_err(invalid);
    }
    let log = [log_header().as_slice(), frames].concat();
    let read = read_log(&log, authority, t.vault, t.device, None).map_err(invalid)?;
    if read.incomplete_tail {
        return Err(ErrorCode::Invalid.into());
    }
    if read.cert.as_ref().is_some_and(|cert| cert != login) {
        return Err(ErrorCode::Forbidden.into());
    }
    Ok(read)
}

/// Nothing past a revocation or membership bound of `device`; records only from writers.
fn check_bounds(
    join: &JoinInfo,
    authority: &VaultAuthority,
    login: &DeviceCert,
    read: &LogRead,
    forwarded: bool,
) -> ApiResult<()> {
    let device = login.device_id;
    let accepted_until = join
        .revocations
        .iter()
        .filter(|r| r.device_id == device)
        .map(|r| r.accepted_until)
        .max();
    if let Some(until) = accepted_until
        && read.frames.iter().any(|f| f.seq > until)
    {
        return Err(ErrorCode::Revoked.into());
    }
    let bound = if forwarded {
        authority.frame_bound(login)
    } else {
        authority.bound(device)
    };
    let beyond_bound = bound.is_some_and(|until| read.frames.iter().any(|f| f.seq > until));
    let writes = authority.may_write(login);
    let unauthorized = read.frames.iter().any(|f| match f.payload {
        Payload::Record(_) => !(writes || forwarded && authority.may_forward_at(login, f.seq)),
        Payload::Checkpoint(_) if !forwarded => !authority.is_owner(login),
        _ => false,
    });
    if beyond_bound || unauthorized {
        return Err(ErrorCode::Forbidden.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_param_absent_present_or_garbage() {
        assert_eq!(query_u64(None, "after").ok(), Some(None));
        assert_eq!(query_u64(Some("after=12"), "after").ok(), Some(Some(12)));
        assert_eq!(query_u64(Some("x=1&after=3"), "after").ok(), Some(Some(3)));
        assert_eq!(
            query_u64(Some("after=1&limit=7"), "limit").ok(),
            Some(Some(7))
        );
        assert!(query_u64(Some("after=-1"), "after").is_err());
        let max = i64::MAX.to_string();
        assert_eq!(
            query_u64(Some(&format!("after={max}")), "after").ok(),
            Some(Some(i64::MAX.cast_unsigned()))
        );
        // Out of database range: 400, not a failed query (500).
        assert!(query_u64(Some("after=9223372036854775808"), "after").is_err());
    }
}
