//! Server settings: TOML file plus `RS_PASS_SERVER_*` environment overrides.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use figment::Figment;
use figment::providers::{Env, Format as _, Serialized, Toml};
use secrecy::SecretString;
use serde::Deserialize;

use crate::Failure;

/// Environment variable prefix; `RS_PASS_SERVER_<FIELD>` overrides `<field>` of the file.
pub const ENV_PREFIX: &str = "RS_PASS_SERVER_";

/// Server configuration. Every field has a default ([`Config::default`]).
#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Serving mode. Relay is the default.
    pub mode: ServerMode,
    /// Directory containing the matching browser code and Wasm binary.
    pub web_vault_assets: Option<PathBuf>,
    /// Address the `rs-pass-server` binary binds. Default `127.0.0.1:8080`
    /// (the Docker image sets `0.0.0.0:8080`). [`crate::serve`] takes a bound listener instead.
    pub listen: SocketAddr,
    /// `sqlite::memory:`, `sqlite://<path>`, a plain file path (SQLite, WAL mode), or
    /// `postgres://…` (feature `postgres`). Default `sqlite://rs-pass-server.sqlite3`.
    pub database_url: String,
    /// PEM certificate chain; with [`Self::tls_key`] the server speaks HTTPS. Default none.
    pub tls_cert: Option<PathBuf>,
    /// PEM private key for [`Self::tls_cert`]. Default none.
    pub tls_key: Option<PathBuf>,
    /// Permit plaintext behind an isolated TLS terminator on a non-loopback listener.
    pub allow_proxy_http: bool,
    /// Required in the `x-rs-pass-registration` header to create a vault. Default none
    /// (anyone may create vaults).
    pub registration_token: Option<SecretString>,
    /// Separate operator token for `/admin/`; none disables the panel and its API.
    pub admin_token: Option<SecretString>,
    /// Largest request body. Default 32 MiB.
    pub max_body_bytes: usize,
    /// Largest frames payload of one log read. Default 32 MiB (`MAX_CHUNK`).
    pub max_chunk_bytes: usize,
    /// Stored bytes per vault: log frames plus the current join file. Default 1 GiB.
    pub vault_quota_bytes: u64,
    /// Devices that may log in to one vault. Default 64.
    pub max_devices_per_vault: u32,
    /// Vaults per server, 0 = unlimited. Default 0.
    pub max_vaults: u64,
    /// Sustained requests per second and client (IPv4 address or IPv6 /64) on
    /// join, challenge, session and admin API routes, 0 = no limit. Default 50.
    pub rate_limit_per_second: u32,
    /// Requests a client IP may burst above the sustained rate. Default 100.
    pub rate_limit_burst: u32,
    /// Take the client IP for rate limiting from the last `X-Forwarded-For` entry (behind a
    /// reverse proxy that appends it). Default false: the TCP peer address.
    pub trust_forwarded_for: bool,
    /// Session token lifetime. Default 3600 s.
    pub session_ttl_secs: u64,
    /// Login challenge lifetime. Default 60 s.
    pub challenge_ttl_secs: u64,
    /// Days the access audit keeps log reads, 0 = forever. Default 90.
    pub audit_days: u32,
    /// Audit rows kept per vault, newest first; older ones are dropped on insert. Default
    /// 100 000; 0 = no cap (a member device pulling in a loop grows the table otherwise).
    pub audit_max_rows: u64,
    /// Log output of the binary. Default `json`.
    pub log_format: LogFormat,
}

/// Server operating mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServerMode {
    #[default]
    Relay,
    VaultDatabase,
}

/// Log line format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Json,
    Pretty,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mode: ServerMode::Relay,
            web_vault_assets: None,
            listen: SocketAddr::from(([127, 0, 0, 1], 8080)),
            database_url: "sqlite://rs-pass-server.sqlite3".to_owned(),
            tls_cert: None,
            tls_key: None,
            allow_proxy_http: false,
            registration_token: None,
            admin_token: None,
            max_body_bytes: 32 * 1024 * 1024,
            max_chunk_bytes: rs_pass_sync_proto::server::MAX_CHUNK,
            vault_quota_bytes: 1024 * 1024 * 1024,
            max_devices_per_vault: 64,
            max_vaults: 0,
            rate_limit_per_second: 50,
            rate_limit_burst: 100,
            trust_forwarded_for: false,
            session_ttl_secs: 3600,
            challenge_ttl_secs: 60,
            audit_days: 90,
            audit_max_rows: 100_000,
            log_format: LogFormat::Json,
        }
    }
}

impl core::fmt::Debug for Config {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // database_url may carry a Postgres password; the token is a secret.
        f.debug_struct("Config")
            .field("mode", &self.mode)
            .field("listen", &self.listen)
            .field("tls", &self.tls_cert.is_some())
            .field("allow_proxy_http", &self.allow_proxy_http)
            .field("registration_token", &self.registration_token.is_some())
            .field("admin_enabled", &self.admin_token.is_some())
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_chunk_bytes", &self.max_chunk_bytes)
            .field("vault_quota_bytes", &self.vault_quota_bytes)
            .field("max_devices_per_vault", &self.max_devices_per_vault)
            .field("max_vaults", &self.max_vaults)
            .field("rate_limit_per_second", &self.rate_limit_per_second)
            .field("rate_limit_burst", &self.rate_limit_burst)
            .field("trust_forwarded_for", &self.trust_forwarded_for)
            .field("session_ttl_secs", &self.session_ttl_secs)
            .field("challenge_ttl_secs", &self.challenge_ttl_secs)
            .field("audit_days", &self.audit_days)
            .field("audit_max_rows", &self.audit_max_rows)
            .field("log_format", &self.log_format)
            .finish_non_exhaustive()
    }
}

impl Config {
    /// Defaults, then the TOML file at `path` (must exist if given), then
    /// `RS_PASS_SERVER_*` variables.
    ///
    /// # Errors
    /// Unreadable file, unknown field, wrongly typed value or invalid admin token.
    pub fn load(path: Option<&Path>) -> anyhow::Result<Self> {
        let mut figment = Figment::new();
        if let Some(path) = path {
            figment = figment.merge(Toml::file_exact(path));
        }
        // Free-form strings are taken verbatim: figment would turn a numeric token into a
        // number and then refuse it as a string.
        let verbatim = [
            "database_url",
            "web_vault_assets",
            "registration_token",
            "admin_token",
            "tls_cert",
            "tls_key",
        ];
        figment = figment.merge(
            Env::prefixed(ENV_PREFIX)
                .ignore(&["config"])
                .ignore(&verbatim),
        );
        for (key, value) in Env::prefixed(ENV_PREFIX).only(&verbatim).iter() {
            figment = figment.merge(Serialized::default(&key.as_str().to_lowercase(), value));
        }
        let config = figment.extract().map_err(|_| Failure::Configuration)?;
        crate::admin::validate_config(&config)?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    #[test]
    #[expect(
        clippy::result_large_err,
        reason = "figment::Jail closure returns figment::Error"
    )]
    fn file_and_env_override_defaults() {
        figment::Jail::expect_with(|jail| {
            jail.create_file("server.toml", "max_vaults = 3\nlog_format = \"pretty\"\n")?;
            jail.set_env("RS_PASS_SERVER_MAX_VAULTS", "5");
            jail.set_env("RS_PASS_SERVER_REGISTRATION_TOKEN", "12345");
            jail.set_env(
                "RS_PASS_SERVER_ADMIN_TOKEN",
                "12345678901234567890123456789012",
            );
            jail.set_env("RS_PASS_SERVER_CONFIG", "server.toml");
            let config = Config::load(Some(Path::new("server.toml")))
                .map_err(|e| figment::Error::from(format!("{e:#}")))?;
            assert_eq!(config.max_vaults, 5);
            assert_eq!(config.log_format, LogFormat::Pretty);
            assert_eq!(config.max_devices_per_vault, 64);
            let token = config
                .registration_token
                .as_ref()
                .map(ExposeSecret::expose_secret);
            assert_eq!(token, Some("12345"));
            assert!(!format!("{config:?}").contains("12345"));
            assert_eq!(
                config.admin_token.as_ref().map(ExposeSecret::expose_secret),
                Some("12345678901234567890123456789012")
            );
            Ok(())
        });
    }

    #[test]
    fn unknown_field_is_refused() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("server.toml");
        std::fs::write(&path, "max_vault = 3\n")?;
        assert!(Config::load(Some(&path)).is_err());
        Ok(())
    }
}
