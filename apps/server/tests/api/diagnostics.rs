//! The same safe failure code reaches HTTP clients, operator logs and diagnostic reports.

use std::path::Path;
use std::sync::Mutex;

use reqwest::StatusCode;
use reqwest::blocking::Response;
use rs_pass_model::VaultId;
use rs_pass_server::Config;
use rs_pass_sync_proto::Cursor;
use rs_pass_sync_proto::server::{self as wire, ErrorBody, ErrorCode};
use tracing_subscriber::EnvFilter;

use crate::support::{Server, TestResult, vault_with_device};

const ADMIN: &str = "private-admin-token-0123456789abcdef";

#[test]
fn failure_codes_match_http_logs_and_report_without_disclosing_inputs() -> TestResult {
    let dir = tempfile::tempdir()?;
    let log = dir.path().join("server.log");
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_ansi(false)
        .with_env_filter(EnvFilter::new("off,rs_pass_server=trace"))
        .with_writer(Mutex::new(std::fs::File::create(&log)?))
        .finish();
    tracing::subscriber::set_global_default(subscriber)?;

    let server = Server::start(Config {
        database_url: "sqlite::memory:".to_owned(),
        rate_limit_per_second: 0,
        admin_token: Some(ADMIN.into()),
        ..Config::default()
    })?;
    request_failures_have_safe_codes(&server)?;
    admin_requests_have_safe_codes(&server)?;
    divergence_keeps_head(&server)?;
    rate_limit_has_code()?;
    storage_failure_has_code(dir.path())?;
    drop(server);
    logs_and_report_have_safe_codes(&log, dir.path())
}

fn request_failures_have_safe_codes(server: &Server) -> TestResult {
    let health = server.http.get(server.url("health")).send()?;
    assert_eq!(health.status(), StatusCode::OK);
    assert!(!health.headers().contains_key("x-rs-pass-error-code"));
    let bad_path = server
        .http
        .get(server.url("vaults/%FF-private-path/join"))
        .send()?;
    failure(
        bad_path,
        StatusCode::BAD_REQUEST,
        ErrorCode::Invalid,
        "INVALID",
    )?;
    let bad_method = server.http.post(server.url("health")).send()?;
    assert!(bad_method.headers().contains_key("allow"));
    failure(
        bad_method,
        StatusCode::METHOD_NOT_ALLOWED,
        ErrorCode::Invalid,
        "INVALID",
    )?;
    let custom_method = server
        .http
        .request(
            reqwest::Method::from_bytes(b"private-method")?,
            server.url("health"),
        )
        .send()?;
    failure(
        custom_method,
        StatusCode::METHOD_NOT_ALLOWED,
        ErrorCode::Invalid,
        "INVALID",
    )?;
    let vault = VaultId::new_random();
    let invalid = server
        .http
        .put(server.vault_url(vault, "join"))
        .header("x-rs-pass-error-code", "private-forged-code")
        .header("x-forwarded-for", "private-forwarded-value")
        .body("private-request-body")
        .send()?;
    failure(
        invalid,
        StatusCode::BAD_REQUEST,
        ErrorCode::Invalid,
        "INVALID",
    )?;
    let unauthorized = server
        .http
        .get(server.vault_url(vault, "heads"))
        .bearer_auth("private-session-token")
        .send()?;
    failure(
        unauthorized,
        StatusCode::UNAUTHORIZED,
        ErrorCode::Unauthorized,
        "UNAUTHORIZED",
    )?;
    Ok(())
}

fn admin_requests_have_safe_codes(server: &Server) -> TestResult {
    let endpoint = format!("http://{}/admin/api/overview", server.addr);
    let response = server.http.get(&endpoint).bearer_auth(ADMIN).send()?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["cache-control"], "no-store");
    failure(
        server
            .http
            .get(&endpoint)
            .bearer_auth("private-wrong-admin-token")
            .send()?,
        StatusCode::UNAUTHORIZED,
        ErrorCode::Unauthorized,
        "UNAUTHORIZED",
    )?;
    failure(
        server
            .http
            .get(format!("{endpoint}?after=private-admin-cursor"))
            .bearer_auth(ADMIN)
            .send()?,
        StatusCode::BAD_REQUEST,
        ErrorCode::Invalid,
        "INVALID",
    )?;
    let storage_default = format!("http://{}/admin/api/storage-default", server.addr);
    failure(
        server
            .http
            .put(&storage_default)
            .bearer_auth(ADMIN)
            .header("content-type", "application/json")
            .body("{\"vault_quota_bytes\":\"private-storage-default-body\"}")
            .send()?,
        StatusCode::BAD_REQUEST,
        ErrorCode::Invalid,
        "INVALID",
    )?;
    assert_eq!(
        server
            .http
            .put(storage_default)
            .bearer_auth(ADMIN)
            .header("content-type", "application/json")
            .body("{\"vault_quota_bytes\":null}")
            .send()?
            .status(),
        StatusCode::NO_CONTENT
    );
    for suffix in ["/sessions", ""] {
        let endpoint = format!(
            "http://{}/admin/api/vaults/private-operator-vault-id{suffix}",
            server.addr
        );
        failure(
            server.http.delete(&endpoint).bearer_auth(ADMIN).send()?,
            StatusCode::BAD_REQUEST,
            ErrorCode::Invalid,
            "INVALID",
        )?;
        failure(
            server
                .http
                .delete(&endpoint)
                .bearer_auth("private-wrong-admin-token")
                .send()?,
            StatusCode::UNAUTHORIZED,
            ErrorCode::Unauthorized,
            "UNAUTHORIZED",
        )?;
    }
    let (vault, _, _) = vault_with_device(server)?;
    for suffix in ["/sessions", ""] {
        let endpoint = format!(
            "http://{}/admin/api/vaults/{}{suffix}",
            server.addr, vault.id
        );
        assert_eq!(
            server
                .http
                .delete(endpoint)
                .bearer_auth(ADMIN)
                .send()?
                .status(),
            StatusCode::NO_CONTENT
        );
    }
    Ok(())
}

fn logs_and_report_have_safe_codes(log: &Path, dir: &Path) -> TestResult {
    let text = std::fs::read_to_string(log)?;
    let events: Vec<serde_json::Value> = text
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let failures: Vec<_> = events
        .iter()
        .filter(|event| {
            event["fields"]["status"]
                .as_u64()
                .is_some_and(|status| status >= 400)
        })
        .collect();
    assert_ne!(failures, [] as [&serde_json::Value; 0]);
    assert!(events.iter().any(|event| {
        event["span"]["route"] == "/admin/api/overview" && event["fields"]["status"] == 200
    }));
    assert!(events.iter().any(|event| {
        event["span"]["route"] == "/admin/api/storage-default"
            && event["span"]["method"] == "PUT"
            && event["fields"]["status"] == 204
    }));
    for route in [
        "/admin/api/vaults/{vault}/sessions",
        "/admin/api/vaults/{vault}",
    ] {
        assert!(events.iter().any(|event| {
            event["span"]["route"] == route
                && event["span"]["method"] == "DELETE"
                && event["fields"]["status"] == 204
        }));
    }
    assert!(failures.iter().all(|event| {
        event["fields"]["code"]
            .as_str()
            .is_some_and(|code| code.starts_with("SRV-SYNC-SRV-"))
    }));
    let report = tokio::runtime::Runtime::new()?
        .block_on(rs_pass_server::diagnostic_report(None, Some(log)));
    for suffix in [
        "INVALID",
        "UNAUTHORIZED",
        "DIVERGED",
        "RATELIMITED",
        "INTERNAL",
    ] {
        let code = format!("SRV-SYNC-SRV-{suffix}");
        assert!(text.contains(&code), "missing log code {code}");
        assert!(report.contains(&code), "missing report code {code}");
    }
    for secret in ["private-", dir.to_str().ok_or("test path")?] {
        assert!(
            !text.contains(secret),
            "log disclosed request or driver data"
        );
        assert!(
            !report.contains(secret),
            "report disclosed request or driver data"
        );
    }
    Ok(())
}

fn failure(
    response: Response,
    status: StatusCode,
    error: ErrorCode,
    suffix: &str,
) -> TestResult<ErrorBody> {
    assert_eq!(response.status(), status);
    assert_eq!(
        response.headers()["x-rs-pass-error-code"],
        format!("SRV-SYNC-SRV-{suffix}")
    );
    assert_eq!(response.headers()["content-type"], wire::CONTENT_TYPE);
    let bytes = response.bytes()?;
    let body: ErrorBody = wire::decode(&bytes)?;
    assert_eq!(body.code, error);
    assert_eq!(bytes.as_ref(), wire::encode(&body)?);
    Ok(body)
}

fn divergence_keeps_head(server: &Server) -> TestResult {
    let (vault, mut device, token) = vault_with_device(server)?;
    let frames = device.frames(2)?;
    assert_eq!(
        server
            .push(&token, vault.id, device.id, Cursor::START, &frames)?
            .status(),
        StatusCode::OK
    );
    let diverged = server.push(&token, vault.id, device.id, Cursor::START, &frames)?;
    let body = failure(
        diverged,
        StatusCode::CONFLICT,
        ErrorCode::Diverged,
        "DIVERGED",
    )?;
    assert_eq!(body.head, Some(device.cursor.into()));
    Ok(())
}

fn rate_limit_has_code() -> TestResult {
    let server = Server::start(Config {
        database_url: "sqlite::memory:".to_owned(),
        rate_limit_per_second: 1,
        rate_limit_burst: 1,
        ..Config::default()
    })?;
    let url = server.vault_url(VaultId::new_random(), "join");
    failure(
        server.http.get(&url).send()?,
        StatusCode::NOT_FOUND,
        ErrorCode::NotFound,
        "NOTFOUND",
    )?;
    failure(
        server.http.get(&url).send()?,
        StatusCode::TOO_MANY_REQUESTS,
        ErrorCode::RateLimited,
        "RATELIMITED",
    )?;
    Ok(())
}

fn storage_failure_has_code(dir: &Path) -> TestResult {
    let database = dir.join("server.sqlite3");
    let server = Server::start(Config {
        database_url: database.to_str().ok_or("test path")?.to_owned(),
        rate_limit_per_second: 0,
        ..Config::default()
    })?;
    assert_eq!(
        server.http.get(server.url("health")).send()?.status(),
        StatusCode::OK
    );
    let connection = rusqlite::Connection::open(database)?;
    // Force a real driver error whose message includes a value that must never reach logs.
    connection.execute_batch(
        "DROP TABLE vaults; CREATE VIEW vaults AS SELECT * FROM \"private-driver-error\";",
    )?;
    failure(
        server
            .http
            .get(server.vault_url(VaultId::new_random(), "join"))
            .send()?,
        StatusCode::INTERNAL_SERVER_ERROR,
        ErrorCode::Internal,
        "INTERNAL",
    )?;
    Ok(())
}
