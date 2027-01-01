use axum::body::Body;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use rs_pass_crypto::{Purpose, Signature, VerifyingKey};
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::server::web_vault::{Account, Login, message};
use rs_pass_sync_proto::server::{Challenge, ErrorCode, Session};
use sha2::{Digest as _, Sha256};

use crate::acl::VaultAuthority;
use crate::app::{App, now_ms};
use crate::join::vault_id;
use crate::relay_policy::{Access, MemberIdentity, authorize};
use crate::reply::{ApiError, ApiResult, Cbor, decode, read_body};
use crate::session::{VaultJoin, bearer, random, vault_join};
use crate::store::{self, SessionRow};

fn digest(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(bytes);
    hash.finalize().into()
}

fn principal(user: &[u8; 16], key: &VerifyingKey) -> DeviceId {
    let mut hash = Sha256::new();
    hash.update(b"rs-pass/v1/web-vault/principal\0");
    hash.update(user);
    hash.update(key.to_bytes());
    DeviceId::from_bytes(
        *hash
            .finalize()
            .first_chunk::<16>()
            .expect("a SHA-256 digest has 32 bytes"),
    )
}

async fn active_accounts(app: &App, vault: VaultId) -> ApiResult<Vec<([u8; 16], VerifyingKey)>> {
    let VaultJoin {
        join,
        version,
        anchor,
    } = vault_join(app, vault).await?;
    let creator = (join.user_id, *join.user_public.signing());
    let authority = app
        .authorities
        .get_or_fold(vault, version, join, anchor)
        .await?;
    Ok(match authority.as_ref() {
        VaultAuthority::Key(_) => vec![creator],
        VaultAuthority::Roster(roster) => roster
            .members
            .iter()
            .filter(|(_, member)| !member.removed)
            .map(|(id, member)| (*id, *member.key.public.signing()))
            .collect(),
    })
}

async fn account(app: &App, vault: VaultId, user: &[u8; 16]) -> ApiResult<VerifyingKey> {
    active_accounts(app, vault)
        .await?
        .into_iter()
        .find_map(|(id, key)| (&id == user).then_some(key))
        .ok_or(ApiError::new(ErrorCode::Forbidden))
}

fn challenge_row(vault: VaultId, principal: DeviceId, nonce: &[u8]) -> store::Challenge {
    store::Challenge {
        nonce_hash: digest(b"rs-pass/v1/web-vault/nonce\0", nonce),
        vault,
        device: principal,
    }
}

pub(super) async fn challenge(
    State(app): State<App>,
    Path(vault): Path<String>,
    body: Body,
) -> ApiResult<Cbor<Challenge>> {
    let vault = vault_id(&vault)?;
    let request: Account = decode(&read_body(body, 128).await?)?;
    let key = account(&app, vault, &request.user).await?;
    authorize(
        &app,
        Access::Member {
            vault,
            member: MemberIdentity::new(request.user, &key),
        },
    )
    .await?;
    let nonce = random()?;
    let now = now_ms();
    let expires_ms = now.saturating_add(app.config.challenge_ttl_secs.saturating_mul(1000));
    app.store
        .add_challenge(
            challenge_row(vault, principal(&request.user, &key), &nonce),
            expires_ms,
            now,
        )
        .await?;
    Ok(Cbor(Challenge { nonce, expires_ms }))
}

pub(super) async fn login(
    State(app): State<App>,
    Path(vault): Path<String>,
    body: Body,
) -> ApiResult<Cbor<Session>> {
    let vault = vault_id(&vault)?;
    let request: Login = decode(&read_body(body, 512).await?)?;
    let key = account(&app, vault, &request.user).await?;
    let principal = principal(&request.user, &key);
    let row = challenge_row(vault, principal, &request.nonce);
    if !app.store.take_challenge(row, now_ms()).await? {
        return Err(ErrorCode::Unauthorized.into());
    }
    key.verify(
        Purpose::Challenge,
        &message(vault, &request.user, &request.nonce),
        &Signature::from_bytes(&request.signature),
    )
    .map_err(|_| ApiError::new(ErrorCode::Unauthorized))?;
    authorize(
        &app,
        Access::Member {
            vault,
            member: MemberIdentity::new(request.user, &key),
        },
    )
    .await?;
    let token = random()?;
    let now = now_ms();
    let expires_ms = now.saturating_add(app.config.session_ttl_secs.saturating_mul(1000));
    app.store
        .add_session(SessionRow {
            token_hash: token_hash(&token),
            vault,
            device: principal,
            expires_ms,
            now_ms: now,
        })
        .await?;
    Ok(Cbor(Session { token, expires_ms }))
}

fn token_hash(token: &[u8]) -> [u8; 32] {
    digest(b"rs-pass/v1/web-vault/token\0", token)
}

pub(super) struct Reader {
    vault: VaultId,
    principal: DeviceId,
}

impl Reader {
    pub(super) async fn require(
        self,
        app: &App,
        vault: VaultId,
    ) -> ApiResult<(DeviceId, [u8; 16])> {
        if self.vault != vault {
            return Err(ErrorCode::Forbidden.into());
        }
        let (user, key) = active_accounts(app, vault)
            .await?
            .into_iter()
            .find(|(id, key)| self.principal == principal(id, key))
            .ok_or(ErrorCode::Forbidden)?;
        authorize(
            app,
            Access::Member {
                vault,
                member: MemberIdentity::new(user, &key),
            },
        )
        .await?;
        Ok((self.principal, user))
    }
}

impl FromRequestParts<App> for Reader {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> ApiResult<Self> {
        let token = bearer(parts)?;
        let (vault, principal) = app
            .store
            .session(token_hash(&*token), now_ms())
            .await?
            .ok_or(ApiError::new(ErrorCode::Unauthorized))?;
        Ok(Self { vault, principal })
    }
}
