//! Device login: challenge, signed answer, bearer session (`docs/tech/sync.md` § Server
//! transport, `crypto.md` § Signatures, purpose `challenge`).

use axum::body::Body;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use base64ct::{Base64UrlUnpadded, Encoding as _};
use rs_pass_crypto::{Purpose, Signature};
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::server::{
    Challenge, ChallengeRequest, ErrorCode, NONCE_LEN, Session, SessionRequest, TOKEN_LEN,
    login_message,
};
use rs_pass_sync_proto::{Authority as _, DeviceCert, JoinInfo};
use sha2::{Digest as _, Sha256};

use crate::acl::VaultAuthority;
use crate::app::{App, now_ms};
use crate::join::vault_id;
use crate::relay_policy::{Access, MemberIdentity, authorize};
use crate::reply::{ApiError, ApiResult, Cbor, decode, read_body};
use crate::store::{self, RegisterDevice, SessionRow};

/// Requests carry small bodies; a cert is well under this.
pub(crate) const LOGIN_BODY_LIMIT: usize = 64 * 1024;

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub(crate) fn random<const N: usize>() -> anyhow::Result<[u8; N]> {
    let mut out = [0; N];
    getrandom::fill(&mut out).map_err(|e| anyhow::anyhow!("OS random generator: {e}"))?;
    Ok(out)
}

/// Stored join file of `vault`, parsed.
pub(crate) struct VaultJoin {
    pub(crate) join: JoinInfo,
    pub(crate) version: u64,
    pub(crate) anchor: Option<[u8; 32]>,
}

/// Stored join file of `vault`, parsed; 404 if the vault does not exist.
pub(crate) async fn vault_join(app: &App, vault: VaultId) -> ApiResult<VaultJoin> {
    let stored = app
        .store
        .join(vault)
        .await?
        .ok_or(ApiError::new(ErrorCode::NotFound))?;
    let join = JoinInfo::from_cbor(&stored.bytes)
        .map_err(|e| anyhow::anyhow!("stored join file unreadable: {e}"))?;
    Ok(VaultJoin {
        join,
        version: stored.version,
        anchor: stored.anchor,
    })
}

pub(crate) async fn challenge(
    State(app): State<App>,
    Path(vault): Path<String>,
    body: Body,
) -> ApiResult<Cbor<Challenge>> {
    let vault = vault_id(&vault)?;
    let request: ChallengeRequest = decode(&read_body(body, LOGIN_BODY_LIMIT).await?)?;
    authorize(&app, Access::Bootstrap(vault)).await?;
    app.store
        .join(vault)
        .await?
        .ok_or(ApiError::new(ErrorCode::NotFound))?;
    let nonce = random::<NONCE_LEN>()?;
    let now = now_ms();
    let expires_ms = now.saturating_add(app.config.challenge_ttl_secs.saturating_mul(1000));
    let row = store::Challenge {
        nonce_hash: sha256(&nonce),
        vault,
        device: request.device_id,
    };
    app.store.add_challenge(row, expires_ms, now).await?;
    Ok(Cbor(Challenge { nonce, expires_ms }))
}

pub(crate) async fn session(
    State(app): State<App>,
    Path(vault): Path<String>,
    body: Body,
) -> ApiResult<Cbor<Session>> {
    let vault = vault_id(&vault)?;
    let request: SessionRequest = decode(&read_body(body, LOGIN_BODY_LIMIT).await?)?;
    let device = request.device_id;
    let row = store::Challenge {
        nonce_hash: sha256(&request.nonce),
        vault,
        device,
    };
    // Consumed before any other check: one attempt per nonce.
    if !app.store.take_challenge(row, now_ms()).await? {
        return Err(ErrorCode::Unauthorized.into());
    }
    let VaultJoin {
        join,
        version,
        anchor,
    } = vault_join(&app, vault).await?;
    if join.revocations.iter().any(|r| r.device_id == device) {
        return Err(ErrorCode::Revoked.into());
    }
    let creator = join.user_id;
    let authority = app
        .authorities
        .get_or_fold(vault, version, join, anchor)
        .await?;
    let cert = login_cert(&app, vault, &authority, &request).await?;
    let message = login_message(vault, device, &request.nonce);
    cert.device_key
        .verify(
            Purpose::Challenge,
            &message,
            &Signature::from_bytes(&request.signature),
        )
        .map_err(|_| ApiError::new(ErrorCode::Unauthorized))?;
    require_relay_access(&app, vault, device).await?;
    if app.policy.is_some() {
        let (member, _) = authority
            .member_identity(creator, &cert)
            .ok_or(ErrorCode::Forbidden)?;
        authorize(&app, Access::Member { vault, member }).await?;
    }
    if request.cert.is_some() {
        register(&app, vault, device, &cert).await?;
    }
    let token = random::<TOKEN_LEN>()?;
    let now = now_ms();
    let expires_ms = now.saturating_add(app.config.session_ttl_secs.saturating_mul(1000));
    let row = SessionRow {
        token_hash: sha256(&token),
        vault,
        device,
        expires_ms,
        now_ms: now,
    };
    app.store.add_session(row).await?;
    Ok(Cbor(Session { token, expires_ms }))
}

async fn require_relay_access(app: &App, vault: VaultId, device: DeviceId) -> ApiResult<()> {
    if app.store.device_blocked(vault, device).await? {
        return Err(ErrorCode::Forbidden.into());
    }
    Ok(())
}

/// Device certificate to check the login against: the stored one, else the one sent,
/// certified by the vault's authority; devices of removed members are refused.
async fn login_cert(
    app: &App,
    vault: VaultId,
    authority: &VaultAuthority,
    request: &SessionRequest,
) -> ApiResult<DeviceCert> {
    let unauthorized = || ApiError::new(ErrorCode::Unauthorized);
    let stored = app.store.device(vault, request.device_id).await?;
    let bytes = match (&stored, &request.cert) {
        (Some(row), _) => &row.cert,
        (None, Some(sent)) => sent,
        (None, None) => return Err(unauthorized()),
    };
    let cert = DeviceCert::from_cbor(bytes).map_err(|_| ApiError::new(ErrorCode::Invalid))?;
    if cert.device_id != request.device_id {
        return Err(unauthorized());
    }
    // 403, not 401: clients log in again on 401.
    if authority.removed(&cert) {
        return Err(ErrorCode::Forbidden.into());
    }
    authority.certify(&cert).map_err(|_| unauthorized())?;
    Ok(cert)
}

/// Remember a device's certificate at its first login (counts against the device limit).
async fn register(app: &App, vault: VaultId, device: DeviceId, cert: &DeviceCert) -> ApiResult<()> {
    let limit = app.config.max_devices_per_vault;
    match app
        .store
        .register_device(
            vault,
            device,
            cert.to_cbor()
                .map_err(|_| ApiError::new(ErrorCode::Invalid))?,
            limit,
        )
        .await?
    {
        RegisterDevice::Registered => Ok(()),
        RegisterDevice::Exists(bytes)
            if DeviceCert::from_cbor(&bytes).ok().as_ref() == Some(cert) =>
        {
            Ok(())
        }
        RegisterDevice::Exists(_) => Err(ErrorCode::Forbidden.into()),
        RegisterDevice::Limit => Err(ErrorCode::Quota.into()),
    }
}

/// Session of the request (`Authorization: Bearer <base64url token>`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Auth {
    pub(crate) vault: VaultId,
    pub(crate) device: DeviceId,
    pub(crate) owner: Option<MemberIdentity>,
}

impl Auth {
    /// Session must belong to `vault`.
    pub(crate) fn require_vault(self, vault: VaultId) -> ApiResult<Self> {
        if self.vault == vault {
            Ok(self)
        } else {
            Err(ErrorCode::Forbidden.into())
        }
    }

    /// A bearer issued before revocation or removal no longer authorizes reads.
    pub(crate) async fn require_current_reader(self, app: &App) -> ApiResult<DeviceCert> {
        let VaultJoin {
            join,
            version,
            anchor,
        } = vault_join(app, self.vault).await?;
        if join.revocations.iter().any(|r| r.device_id == self.device) {
            return Err(ErrorCode::Revoked.into());
        }
        let row = app
            .store
            .device(self.vault, self.device)
            .await?
            .ok_or(ApiError::new(ErrorCode::Forbidden))?;
        let cert = DeviceCert::from_cbor(&row.cert)
            .map_err(|_| anyhow::anyhow!("stored certificate unreadable"))?;
        let authority = app
            .authorities
            .get_or_fold(self.vault, version, join, anchor)
            .await?;
        if cert.device_id != self.device || !authority.may_read(&cert) {
            return Err(ErrorCode::Forbidden.into());
        }
        Ok(cert)
    }
}

impl FromRequestParts<App> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> ApiResult<Self> {
        let token = bearer(parts)?;
        let (vault, device) = app
            .store
            .session(sha256(&*token), now_ms())
            .await?
            .ok_or(ApiError::new(ErrorCode::Unauthorized))?;
        require_relay_access(app, vault, device).await?;
        let mut auth = Self {
            vault,
            device,
            owner: None,
        };
        if app.policy.is_some() {
            let (member, owner) = current_member(app, auth).await?;
            authorize(app, Access::Member { vault, member }).await?;
            auth.owner = owner.then_some(member);
        }
        Ok(auth)
    }
}

async fn current_member(app: &App, auth: Auth) -> ApiResult<(MemberIdentity, bool)> {
    let vault = auth.vault;
    let VaultJoin {
        join,
        version,
        anchor,
    } = vault_join(app, vault).await?;
    if join.revocations.iter().any(|r| r.device_id == auth.device) {
        return Err(ErrorCode::Revoked.into());
    }
    let row = app
        .store
        .device(vault, auth.device)
        .await?
        .ok_or(ErrorCode::Forbidden)?;
    let cert = DeviceCert::from_cbor(&row.cert).map_err(|_| ErrorCode::Internal)?;
    let creator = join.user_id;
    let authority = app
        .authorities
        .get_or_fold(vault, version, join, anchor)
        .await?;
    if cert.device_id != auth.device {
        return Err(ErrorCode::Forbidden.into());
    }
    authority
        .member_identity(creator, &cert)
        .ok_or(ErrorCode::Forbidden.into())
}

pub(crate) fn bearer(parts: &Parts) -> ApiResult<zeroize::Zeroizing<[u8; TOKEN_LEN]>> {
    let unauthorized = || ApiError::new(ErrorCode::Unauthorized);
    let encoded = parts
        .headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(unauthorized)?
        .trim();
    let mut token = zeroize::Zeroizing::new([0; TOKEN_LEN]);
    let decoded = Base64UrlUnpadded::decode(encoded, &mut *token).map_err(|_| unauthorized())?;
    if decoded.len() != TOKEN_LEN {
        return Err(unauthorized());
    }
    Ok(token)
}
