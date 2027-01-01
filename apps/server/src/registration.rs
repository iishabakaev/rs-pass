//! Effective registration policy: persistent operator override or startup configuration.

use axum::http::HeaderMap;
use rs_pass_sync_proto::server::{ErrorCode, REGISTRATION_HEADER};
use secrecy::ExposeSecret as _;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use crate::app::App;
use crate::reply::ApiResult;
use crate::{Config, Failure};

#[derive(Clone, Copy)]
pub(crate) enum Registration {
    Config,
    Open,
    Token([u8; 32]),
}

impl std::fmt::Debug for Registration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.source())
    }
}

impl Registration {
    pub(crate) fn source(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Open | Self::Token(_) => "override",
        }
    }

    pub(crate) fn hash(self, config: &Config) -> Option<[u8; 32]> {
        match self {
            Self::Config => config
                .registration_token
                .as_ref()
                .map(|token| Sha256::digest(token.expose_secret().as_bytes()).into()),
            Self::Open => None,
            Self::Token(hash) => Some(hash),
        }
    }

    pub(crate) fn validate_operator(self, config: &Config) -> anyhow::Result<()> {
        if let (Some(hash), Some(admin)) = (self.hash(config), &config.admin_token) {
            let admin_hash: [u8; 32] = Sha256::digest(admin.expose_secret().as_bytes()).into();
            if bool::from(hash.ct_eq(&admin_hash)) {
                return Err(Failure::Configuration.into());
            }
        }
        Ok(())
    }
}

pub(crate) async fn authorize(app: &App, headers: &HeaderMap) -> ApiResult<()> {
    let policy = app.store.registration().await?;
    policy.validate_operator(&app.config)?;
    let Some(expected) = policy.hash(&app.config) else {
        return Ok(());
    };
    let mut values = headers.get_all(REGISTRATION_HEADER).iter();
    let given = values
        .next()
        .map(axum::http::HeaderValue::as_bytes)
        .unwrap_or_default();
    let given: [u8; 32] = Sha256::digest(given).into();
    if values.next().is_some() || !bool::from(given.ct_eq(&expected)) {
        return Err(ErrorCode::RegistrationRequired.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn persisted_registration_token_cannot_become_operator_credential() -> anyhow::Result<()>
    {
        let dir = tempfile::tempdir()?;
        let database = dir.path().join("server.sqlite3").display().to_string();
        let token = "replacement-registration-0123456789abcdef";
        let store = crate::store::Store::open(&database).await?;
        store
            .set_registration(Registration::Token(Sha256::digest(token.as_bytes()).into()))
            .await?;
        drop(store);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let error = crate::serve_until(
            listener,
            Config {
                database_url: database,
                admin_token: Some(token.into()),
                ..Config::default()
            },
            std::future::ready(()),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<Failure>(),
            Some(Failure::Configuration)
        ));
        assert!(!error.to_string().contains(token));
        Ok(())
    }
}
