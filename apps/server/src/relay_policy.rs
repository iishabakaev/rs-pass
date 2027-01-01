//! Optional access policy for embedders of the encrypted relay.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use rs_pass_crypto::VerifyingKey;
use rs_pass_model::VaultId;
use rs_pass_sync_proto::membership::{MemberKey, UserId};
use rs_pass_sync_proto::server::ErrorCode;
use rs_pass_sync_proto::server::account_discovery::{
    Capability, LookupRequest, LookupResponse, VERSION,
};
use secrecy::SecretString;

use crate::app::App;
use crate::reply::{ApiResult, Cbor, read_body};
use crate::session::Auth;
use crate::store::Store;
use crate::{Config, Failure};

/// Identity derived from a verified signature under the vault's authority.
#[derive(Clone, Copy)]
pub struct MemberIdentity {
    pub user_id: UserId,
    pub signing_key: [u8; 32],
}

impl std::fmt::Debug for MemberIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemberIdentity").finish_non_exhaustive()
    }
}

impl MemberIdentity {
    pub(crate) fn new(user_id: UserId, signing: &VerifyingKey) -> Self {
        Self {
            user_id,
            signing_key: signing.to_bytes(),
        }
    }
}

/// Relay operations subject to policy.
#[derive(Debug)]
pub enum Access {
    /// Public join-file download, device challenge or snapshot delivery for a known vault.
    Bootstrap(VaultId),
    /// The join file was verified under the creator key.
    Create {
        vault: VaultId,
        creator: MemberIdentity,
        credential: SecretString,
    },
    /// A request signed by a current owner or bearing a current device session.
    Member {
        vault: VaultId,
        member: MemberIdentity,
    },
}

/// Outcome of an exact lookup, including a policy-defined account rate limit.
pub enum DirectoryMatch {
    Found(Box<MemberKey>),
    Absent,
    RateLimited,
}

impl std::fmt::Debug for DirectoryMatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Found(_) => "Found",
            Self::Absent => "Absent",
            Self::RateLimited => "RateLimited",
        })
    }
}

/// An embedder can enforce access constraints and support opt-in exact-email discovery.
/// Methods run on blocking workers. Error details stay out of HTTP responses and traces.
pub trait AccessPolicy: std::fmt::Debug + Send + Sync + 'static {
    /// # Errors
    /// The policy could not determine whether to grant access.
    fn allows(&self, operation: Access) -> anyhow::Result<bool>;

    /// Release a create reservation after a failed storage write or vault deletion.
    /// Embedders that reserve IDs must serialize create and delete for each ID.
    ///
    /// # Errors
    /// The reservation could not be released.
    fn release(&self, _vault: VaultId) -> anyhow::Result<()> {
        Ok(())
    }

    /// # Errors
    /// The directory was unavailable.
    fn discover(&self, requester: MemberIdentity, email: &str) -> anyhow::Result<DirectoryMatch>;
}

/// Relay storage controls for the process that owns the embedded router.
pub struct RelayControl {
    app: App,
    pruner: Option<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for RelayControl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayControl").finish_non_exhaustive()
    }
}

impl Drop for RelayControl {
    fn drop(&mut self) {
        if let Some(pruner) = &self.pruner {
            pruner.abort();
        }
    }
}

impl RelayControl {
    /// Whether the relay still stores a vault.
    ///
    /// # Errors
    /// The database could not read the vault index.
    pub async fn contains(&self, vault: VaultId) -> anyhow::Result<bool> {
        Ok(self.app.store.join(vault).await?.is_some())
    }

    /// Purge a vault after the embedder has disabled its access and drained requests.
    ///
    /// # Errors
    /// The database could not finish deletion. Retrying is safe.
    pub async fn purge(&self, vault: VaultId) -> anyhow::Result<()> {
        self.app.store.delete_vault(vault).await?;
        self.app.authorities.forget(vault);
        Ok(())
    }
}

/// Build an API router with a caller-owned access policy and server lifecycle.
/// The caller serves it with `SocketAddr` connect information and retains the control.
///
/// # Errors
/// Configuration or database initialization failed.
pub async fn open(
    config: Config,
    policy: Arc<dyn AccessPolicy>,
) -> anyhow::Result<(Router, RelayControl)> {
    crate::admin::validate_config(&config)?;
    if config.admin_token.is_some() {
        anyhow::bail!("embedded relay requires its operator to manage access");
    }
    let store = Store::open(&config.database_url)
        .await
        .map_err(|_| Failure::Database)?;
    store
        .registration()
        .await
        .map_err(|_| Failure::Database)?
        .validate_operator(&config)?;
    let web_assets = crate::web_vault::Assets::load(&config)?;
    let (router, pruner, app) = crate::app::router(store, config, web_assets, Some(policy));
    Ok((router, RelayControl { app, pruner }))
}

pub(crate) async fn authorize(app: &App, operation: Access) -> ApiResult<()> {
    let Some(policy) = app.policy.clone() else {
        return Ok(());
    };
    let denied = match operation {
        Access::Bootstrap(_) => ErrorCode::NotFound,
        Access::Create { .. } => ErrorCode::RegistrationRequired,
        Access::Member { .. } => ErrorCode::Forbidden,
    };
    if !policy_call(move || policy.allows(operation)).await? {
        return Err(denied.into());
    }
    Ok(())
}

pub(crate) async fn release(app: &App, vault: VaultId) -> ApiResult<()> {
    if let Some(policy) = app.policy.clone() {
        policy_call(move || policy.release(vault)).await?;
    }
    Ok(())
}

async fn policy_call<T: Send + 'static>(
    call: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> ApiResult<T> {
    Ok(tokio::task::spawn_blocking(call)
        .await
        .map_err(anyhow::Error::from)??)
}

pub(crate) async fn probe() -> Cbor<Capability> {
    Cbor(Capability { version: VERSION })
}

pub(crate) async fn discover(
    State(app): State<App>,
    auth: Auth,
    Path(vault): Path<String>,
    body: Body,
) -> ApiResult<Cbor<LookupResponse>> {
    auth.require_vault(crate::join::vault_id(&vault)?)?;
    let requester = auth.owner.ok_or(ErrorCode::Forbidden)?;
    let bytes = read_body(body, 512).await?;
    let mut decoder = minicbor::Decoder::new(&bytes);
    let lookup: LookupRequest<'_> = decoder.decode().map_err(|_| ErrorCode::Invalid)?;
    if decoder.position() != bytes.len() {
        return Err(ErrorCode::Invalid.into());
    }
    let email = lookup.email.to_owned();
    let policy = app.policy.clone().ok_or(ErrorCode::NotFound)?;
    match policy_call(move || policy.discover(requester, &email)).await? {
        DirectoryMatch::Found(member) => Ok(Cbor(LookupResponse {
            member_key: member.to_text(),
        })),
        DirectoryMatch::Absent => Err(ErrorCode::NotFound.into()),
        DirectoryMatch::RateLimited => Err(ErrorCode::RateLimited.into()),
    }
}
