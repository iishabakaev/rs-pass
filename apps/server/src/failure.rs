//! Fixed operational failures shared by the library, command line and report allowlist.

use std::fmt;

use rs_pass_diagnostics::{Cause, Code, Component, Step};

/// Safe server command errors. Parser, driver and OS descriptions are deliberately discarded.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum Failure {
    Configuration,
    TlsConfiguration,
    Runtime,
    Listen,
    Database,
    Tls,
    Serve,
    HealthClient,
    HealthRequest,
    HealthStatus(reqwest::StatusCode),
    ReportRuntime,
    ReportPrint,
    ReportCreate,
    ReportWrite,
}

impl Failure {
    const FIXED: [Self; 13] = [
        Self::Configuration,
        Self::TlsConfiguration,
        Self::Runtime,
        Self::Listen,
        Self::Database,
        Self::Tls,
        Self::Serve,
        Self::HealthClient,
        Self::HealthRequest,
        Self::ReportRuntime,
        Self::ReportPrint,
        Self::ReportCreate,
        Self::ReportWrite,
    ];

    /// The same code is shown on stderr, logged and retained in reviewed reports.
    #[must_use]
    pub fn code(self) -> Code {
        let (step, cause, _) = self.details();
        Code {
            component: Component::Server,
            step,
            cause,
        }
    }

    pub(crate) fn known_code(value: &str) -> Option<Code> {
        if let Some(code) = Self::FIXED
            .into_iter()
            .map(Self::code)
            .find(|code| code.to_string() == value)
        {
            return Some(code);
        }
        let status = value
            .strip_prefix("SRV-HEALTHCHECK-HTTP-")?
            .parse::<u16>()
            .ok()?;
        let status = reqwest::StatusCode::from_u16(status).ok()?;
        if status.is_success() {
            return None;
        }
        let code = Self::HealthStatus(status).code();
        (code.to_string() == value).then_some(code)
    }

    fn details(self) -> (Step, Cause, &'static str) {
        match self {
            Self::Configuration => (
                Step::Config,
                Cause::new("INVALID"),
                "configuration unreadable or invalid; check the TOML file and environment overrides",
            ),
            Self::TlsConfiguration => (
                Step::Config,
                Cause::new("TLS"),
                "set tls_cert and tls_key together, or use loopback or an isolated proxy backend",
            ),
            Self::Runtime => (
                Step::Serve,
                Cause::new("RUNTIME"),
                "server runtime unavailable",
            ),
            Self::Listen => (
                Step::Serve,
                Cause::new("LISTEN"),
                "cannot bind listener; check the listen address, port and permissions",
            ),
            Self::Database => (
                Step::Serve,
                Cause::new("DB"),
                "cannot open or migrate database; check configuration, backend support and permissions",
            ),
            Self::Tls => (
                Step::Serve,
                Cause::new("TLS"),
                "cannot configure TLS; check certificate and key files",
            ),
            Self::Serve => (Step::Serve, Cause::new("IO"), "server listener failed"),
            Self::HealthClient => (
                Step::Healthcheck,
                Cause::new("CLIENT"),
                "local healthcheck client unavailable",
            ),
            Self::HealthRequest => (
                Step::Healthcheck,
                Cause::new("HTTP"),
                "local server unreachable or TLS handshake failed",
            ),
            Self::HealthStatus(status) => (
                Step::Healthcheck,
                Cause::status("HTTP", i64::from(status.as_u16())),
                "local server unhealthy",
            ),
            Self::ReportRuntime => (
                Step::Debug,
                Cause::new("RUNTIME"),
                "diagnostic runtime unavailable",
            ),
            Self::ReportPrint => (
                Step::Debug,
                Cause::named("REPORT", "PRINT"),
                "cannot print diagnostic report",
            ),
            Self::ReportCreate => (
                Step::Debug,
                Cause::named("REPORT", "CREATE"),
                "cannot create diagnostic report (new file required)",
            ),
            Self::ReportWrite => (
                Step::Debug,
                Cause::named("REPORT", "WRITE"),
                "cannot write diagnostic report",
            ),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.details().2)
    }
}

impl std::error::Error for Failure {}
