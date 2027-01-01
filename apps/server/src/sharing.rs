//! Privately delivered, owner-scoped snapshots. The relay never has a decryption key.
use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, Response};
use axum::routing::{get, post};
use rs_pass_crypto::{Purpose, Signature, VerifyingKey};
use rs_pass_model::ShareId;
use rs_pass_sync_proto::server::ErrorCode;
use rs_pass_sync_proto::server::sharing::{
    Issue, MAX_CIPHERTEXT, MAX_ENVELOPE, MAX_ESCROW_CIPHERTEXT, MAX_LIFETIME_MS, MAX_OPENINGS,
    Operation, Parcel, Proof, Shares, Summary,
};

use crate::app::{App, now_ms};
use crate::join::vault_id;
use crate::relay_policy::{Access, authorize};
use crate::reply::{ApiError, ApiResult, Cbor, decode, read_body};
use crate::session::Auth;
use crate::store::sharing::{ShareLookup, VerifiedShare};

pub(crate) fn api_routes() -> Router<App> {
    Router::new()
        .route("/v1/vaults/{vault}/shares", get(list).post(issue))
        .route(
            "/v1/vaults/{vault}/shares/{id}",
            axum::routing::delete(revoke).put(refresh_escrow),
        )
        .route("/v1/vaults/{vault}/shares/{id}/open", post(open_link))
        .route("/v1/vaults/{vault}/shares/{id}/request", post(request))
        .route("/v1/vaults/{vault}/shares/{id}/claim", post(claim))
        .layer(middleware::from_fn(private_headers))
}

pub(crate) fn static_routes(assets: Option<crate::web_vault::Assets>) -> Router<App> {
    let mut routes = Router::new()
        .route(
            "/share/",
            get(|| async { Html(include_str!("sharing/index.html")) }),
        )
        .route(
            "/share/page.js",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("sharing/page.js"),
                )
            }),
        );
    if let Some(crate::web_vault::Assets { js, wasm }) = assets {
        routes = routes
            .route(
                "/share/web_vault.js",
                get(move || async move { ([(header::CONTENT_TYPE, "text/javascript")], js) }),
            )
            .route(
                "/share/web_vault_bg.wasm",
                get(move || async move { ([(header::CONTENT_TYPE, "application/wasm")], wasm) }),
            );
    }
    routes.layer(middleware::from_fn(private_headers))
}

async fn private_headers(request: axum::extract::Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"),
    );
    response
}

async fn owner(app: &App, auth: Auth, vault: rs_pass_model::VaultId) -> ApiResult<()> {
    auth.require_vault(vault)?;
    if !crate::audit::is_owner(app, vault, auth).await? {
        return Err(ErrorCode::Forbidden.into());
    }
    Ok(())
}

async fn issue(
    State(app): State<App>,
    auth: Auth,
    Path(vault): Path<String>,
    body: Body,
) -> ApiResult<StatusCode> {
    let vault = vault_id(&vault)?;
    owner(&app, auth, vault).await?;
    let limit = app
        .config
        .max_body_bytes
        .min(MAX_ESCROW_CIPHERTEXT + MAX_ENVELOPE + 128);
    let bytes = read_body(body, limit).await?;
    let issue: Issue = decode(&bytes)?;
    validate(&issue)?;
    if let Some(signer) = issue.escrow_signer
        && issue
            .parcel
            .verified_escrow(vault, issue.id, &signer)
            .is_none()
    {
        return Err(ErrorCode::Invalid.into());
    }
    if !app.store.issue_share(vault, now_ms(), issue).await? {
        return Err(ErrorCode::Quota.into());
    }
    Ok(StatusCode::CREATED)
}

fn validate(issue: &Issue) -> ApiResult<()> {
    let valid_policy = match &issue.parcel.wrapped_key {
        Some(key) => {
            !key.is_empty()
                && key.len() <= MAX_ENVELOPE
                && issue.openings == 0
                && issue.delay_ms > 0
                && issue.delay_ms < issue.lifetime_ms
        }
        None => {
            (1..=MAX_OPENINGS).contains(&issue.openings)
                && issue.delay_ms == 0
                && issue.escrow_signer.is_none()
        }
    };
    let maximum = if issue.escrow_signer.is_some() {
        MAX_ESCROW_CIPHERTEXT
    } else {
        MAX_CIPHERTEXT
    };
    if !valid_policy
        || issue.lifetime_ms == 0
        || issue.lifetime_ms > MAX_LIFETIME_MS
        || !(rs_pass_crypto::SEAL_OVERHEAD..=maximum).contains(&issue.parcel.ciphertext.len())
        || VerifyingKey::from_bytes(&issue.verifier).is_err()
    {
        return Err(ErrorCode::Invalid.into());
    }
    Ok(())
}

async fn refresh_escrow(
    State(app): State<App>,
    auth: Auth,
    Path(path): Path<(String, String)>,
    body: Body,
) -> ApiResult<StatusCode> {
    let mut lookup = lookup(path)?;
    owner(&app, auth, lookup.vault).await?;
    let limit = app
        .config
        .max_body_bytes
        .min(MAX_ESCROW_CIPHERTEXT + MAX_ENVELOPE + 128);
    let bytes = read_body(body, limit).await?;
    let parcel: Parcel = decode(&bytes)?;
    if !(rs_pass_crypto::SEAL_OVERHEAD..=MAX_ESCROW_CIPHERTEXT).contains(&parcel.ciphertext.len())
        || parcel
            .wrapped_key
            .as_ref()
            .is_none_or(|key| key.len() > MAX_ENVELOPE)
    {
        return Err(ErrorCode::Invalid.into());
    }
    let not_found = || ApiError::new(ErrorCode::NotFound);
    let verifier = app
        .store
        .escrow_signer(lookup)
        .await?
        .ok_or_else(not_found)?;
    if parcel
        .verified_escrow(lookup.vault, lookup.id, &verifier)
        .is_none()
    {
        return Err(ErrorCode::Forbidden.into());
    }
    lookup.now = now_ms();
    if !app
        .store
        .refresh_escrow(VerifiedShare { lookup, verifier }, parcel)
        .await?
    {
        return Err(not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn list(
    State(app): State<App>,
    auth: Auth,
    Path(vault): Path<String>,
) -> ApiResult<Cbor<Shares>> {
    let vault = vault_id(&vault)?;
    owner(&app, auth, vault).await?;
    Ok(Cbor(Shares(app.store.list_shares(vault, now_ms()).await?)))
}

async fn revoke(
    State(app): State<App>,
    auth: Auth,
    Path(path): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    let lookup = lookup(path)?;
    owner(&app, auth, lookup.vault).await?;
    if !app.store.revoke_share(lookup).await? {
        return Err(ErrorCode::NotFound.into());
    }
    Ok(StatusCode::NO_CONTENT)
}

fn lookup((vault, id): (String, String)) -> ApiResult<ShareLookup> {
    Ok(ShareLookup {
        vault: vault_id(&vault)?,
        id: id
            .parse::<ShareId>()
            .map_err(|_| ApiError::new(ErrorCode::Invalid))?,
        now: now_ms(),
    })
}

async fn verify(
    app: &App,
    path: (String, String),
    operation: Operation,
    body: Body,
) -> ApiResult<VerifiedShare> {
    let bytes = read_body(body, 80).await?;
    let proof: Proof = decode(&bytes)?;
    let mut lookup = lookup(path)?;
    let not_found = || ApiError::new(ErrorCode::NotFound);
    let verifier = app
        .store
        .share_verifier(lookup)
        .await?
        .ok_or_else(not_found)?;
    VerifyingKey::from_bytes(&verifier)
        .and_then(|key| {
            key.verify(
                Purpose::ShareDelivery,
                &operation.message(lookup.vault, lookup.id),
                &Signature::from_bytes(&proof.0),
            )
        })
        .map_err(|_| not_found())?;
    authorize(app, Access::Bootstrap(lookup.vault)).await?;
    lookup.now = now_ms();
    Ok(VerifiedShare { lookup, verifier })
}

async fn open_link(
    State(app): State<App>,
    Path(path): Path<(String, String)>,
    body: Body,
) -> ApiResult<Cbor<Parcel>> {
    deliver(&app, path, Operation::Open, body).await
}

async fn claim(
    State(app): State<App>,
    Path(path): Path<(String, String)>,
    body: Body,
) -> ApiResult<Cbor<Parcel>> {
    deliver(&app, path, Operation::Claim, body).await
}

async fn deliver(
    app: &App,
    path: (String, String),
    operation: Operation,
    body: Body,
) -> ApiResult<Cbor<Parcel>> {
    let share = verify(app, path, operation, body).await?;
    app.store
        .deliver_share(share, operation == Operation::Claim)
        .await?
        .map(Cbor)
        .ok_or_else(|| ErrorCode::NotFound.into())
}

async fn request(
    State(app): State<App>,
    Path(path): Path<(String, String)>,
    body: Body,
) -> ApiResult<Cbor<Summary>> {
    let share = verify(&app, path, Operation::Request, body).await?;
    app.store
        .request_share(share)
        .await?
        .map(Cbor)
        .ok_or_else(|| ErrorCode::NotFound.into())
}
