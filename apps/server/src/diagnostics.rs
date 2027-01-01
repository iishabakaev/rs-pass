//! A whitelist of settings and structured log metadata, never configuration dumps.

pub(crate) mod code;
mod logs;

use std::fmt::Write as _;
use std::path::Path;

use crate::{Config, Failure, LogFormat, store};

/// Collect server settings and the existing database's migration level without starting it.
///
/// Missing databases, unsupported backends and failed probes produce
/// fixed unavailable states. No database is created or migrated. Log input contributes only
/// allowlisted severities, HTTP failure status numbers and server error codes, never arbitrary strings.
pub async fn diagnostic_report(config: Option<&Config>, log_file: Option<&Path>) -> String {
    let mut out = format!(
        "rs-pass-server diagnostic report\n\
         Check before sharing: versions, safe settings and error metadata only.\n\
         Nothing is uploaded.\n\n\
         app: rs-pass-server {}\nos: {}\narch: {}\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
    );
    if let Some(config) = config {
        settings(&mut out, config);
        let migration = store::diagnostics::migration_version(&config.database_url).await;
        let _ = writeln!(out, "migration: {migration}\n");
    } else {
        let _ = writeln!(
            out,
            "\n[settings]\nconfiguration: unavailable\nconfiguration_error: {}\n\
             migration: unavailable (configuration)\n",
            Failure::Configuration.code(),
        );
    }
    logs::append(&mut out, log_file);
    out
}

fn settings(out: &mut String, config: &Config) {
    let backend = if config.database_url.starts_with("postgres://")
        || config.database_url.starts_with("postgresql://")
    {
        "postgres"
    } else {
        "sqlite"
    };
    let _ = writeln!(out, "\n[settings]\ndatabase: {backend}");
    macro_rules! field {
        ($name:ident) => {
            let _ = writeln!(out, "{}: {}", stringify!($name), config.$name);
        };
    }
    field!(max_body_bytes);
    field!(max_chunk_bytes);
    field!(vault_quota_bytes);
    field!(max_devices_per_vault);
    field!(max_vaults);
    field!(rate_limit_per_second);
    field!(rate_limit_burst);
    field!(trust_forwarded_for);
    field!(session_ttl_secs);
    field!(challenge_ttl_secs);
    field!(audit_days);
    field!(audit_max_rows);
    let tls = match (config.tls_cert.is_some(), config.tls_key.is_some()) {
        (true, true) => "configured",
        (false, false) => "off",
        _ => "incomplete",
    };
    let _ = writeln!(out, "tls: {tls}");
    let _ = writeln!(
        out,
        "registration_token: {}",
        config.registration_token.is_some()
    );
    let _ = writeln!(out, "admin_enabled: {}", config.admin_token.is_some());
    let format = match config.log_format {
        LogFormat::Json => "json",
        LogFormat::Pretty => "pretty",
    };
    let _ = writeln!(out, "log_format: {format}");
}
