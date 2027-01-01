use reqwest::StatusCode;
use rs_pass_model::VaultId;
use rs_pass_server::Config;
use rs_pass_sync_proto::Cursor;
use rs_pass_sync_proto::server::ErrorCode;
use serde_json::{Value, json};

use crate::support::{Server, TestResult, code, vault_with_device};

pub(super) const ADMIN: &str = "test-operator-token-0123456789abcdef";
pub(super) const REGISTRATION: &str = "test-registration-token-0123456789";

pub(super) fn config() -> Config {
    Config {
        database_url: "sqlite::memory:".to_owned(),
        admin_token: Some(ADMIN.into()),
        ..Config::default()
    }
}

pub(super) fn url(server: &Server, path: &str) -> String {
    format!("http://{}{path}", server.addr)
}

pub(super) fn overview(server: &Server) -> TestResult<Value> {
    overview_from(server, None)
}

fn overview_from(server: &Server, ip: Option<&str>) -> TestResult<Value> {
    let mut request = server
        .http
        .get(url(server, "/admin/api/overview"))
        .bearer_auth(ADMIN);
    if let Some(ip) = ip {
        request = request.header("x-forwarded-for", ip);
    }
    let response = request.send()?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "application/json");
    assert_private(&response);
    Ok(serde_json::from_slice(&response.bytes()?)?)
}

pub(super) fn assert_private(response: &reqwest::blocking::Response) {
    let headers = response.headers();
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(headers["referrer-policy"], "no-referrer");
    assert_eq!(headers["x-content-type-options"], "nosniff");
    assert_eq!(headers["cross-origin-resource-policy"], "same-origin");
    let csp = headers["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(csp.contains("form-action 'none'"));
    assert!(!headers.contains_key("set-cookie"));
    assert!(!headers.contains_key("access-control-allow-origin"));
}

#[test]
fn admin_routes_are_absent_until_explicitly_enabled() -> TestResult {
    let server = Server::start(Config {
        admin_token: None,
        ..config()
    })?;
    for path in [
        "/admin",
        "/admin/",
        "/admin/admin.js",
        "/admin/owner-changes.js",
        "/admin/vaults.js",
        "/admin/quotas.js",
        "/admin/registration.js",
        "/admin/vault-limit.js",
        "/admin/device-limit.js",
        "/admin/storage-default.js",
        "/admin/admin.css",
        "/admin/api/overview",
    ] {
        let response = server
            .http
            .get(url(&server, path))
            .bearer_auth(ADMIN)
            .send()?;
        assert_private(&response);
        assert_eq!(code(response)?.1, ErrorCode::NotFound);
    }
    Ok(())
}

#[test]
fn operator_device_and_registration_credentials_are_isolated() -> TestResult {
    let server = Server::start(config())?;
    let (vault, _, device_token) = vault_with_device(&server)?;
    let endpoint = url(&server, "/admin/api/overview");
    for token in [None, Some("wrong"), Some(device_token.as_str())] {
        let mut request = server.http.get(&endpoint);
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.send()?;
        assert_private(&response);
        assert_eq!(code(response)?.1, ErrorCode::Unauthorized);
    }
    let query = format!("{endpoint}?token={ADMIN}");
    assert_eq!(
        code(server.http.get(query).send()?)?.1,
        ErrorCode::Unauthorized
    );
    let repeated = server
        .http
        .get(&endpoint)
        .header("authorization", format!("Bearer {ADMIN}"))
        .header("authorization", "Bearer wrong")
        .send()?;
    assert_eq!(code(repeated)?.1, ErrorCode::Unauthorized);
    let device = server
        .http
        .get(server.vault_url(vault.id, "usage"))
        .bearer_auth(ADMIN)
        .send()?;
    assert_eq!(code(device)?.1, ErrorCode::Unauthorized);
    assert_eq!(overview(&server)?["totals"]["vaults"], 1);

    let server = Server::start(Config {
        registration_token: Some(REGISTRATION.into()),
        ..config()
    })?;
    let registration = server
        .http
        .get(url(&server, "/admin/api/overview"))
        .bearer_auth(REGISTRATION)
        .send()?;
    assert_eq!(code(registration)?.1, ErrorCode::Unauthorized);
    assert_eq!(overview(&server)?["limits"]["registration_required"], true);
    Ok(())
}

#[test]
fn admin_overview_tracks_sync_metadata_without_disclosing_credentials() -> TestResult {
    let server = Server::start(config())?;
    assert_eq!(
        overview(&server)?["totals"],
        json!({"vaults": 0, "stored_bytes": 0, "devices": 0, "active_sessions": 0})
    );
    let (vault, mut device, token) = vault_with_device(&server)?;
    let second = vault.device()?;
    let _ = server.login(&vault, &second)?;
    let frames = device.frames(3)?;
    assert_eq!(
        server
            .push(&token, vault.id, device.id, Cursor::START, &frames)?
            .status(),
        StatusCode::OK
    );
    let bytes = vault.join.to_cbor()?.len() + frames.concat().len();
    let data = overview(&server)?;
    assert_eq!(data["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(data["database"], "sqlite");
    assert_eq!(data["next_after"], Value::Null);
    assert_eq!(
        data["totals"],
        json!({"vaults": 1, "stored_bytes": bytes, "devices": 2, "active_sessions": 2})
    );
    assert_eq!(
        data["vaults"],
        json!([{
            "id": vault.id.to_string(), "stored_bytes": bytes, "devices": 2,
            "active_sessions": 2, "last_sync_ms": data["vaults"][0]["last_sync_ms"], "quota_bytes": null,
        }])
    );
    assert!(data["vaults"][0]["last_sync_ms"].as_u64().unwrap() > 0);
    assert_eq!(
        data["limits"],
        json!({
            "vault_quota_bytes": 1_073_741_824, "max_devices_per_vault": 64,
            "vault_quota_bytes_source": "config",
            "max_devices_per_vault_source": "config",
            "max_vaults": 0, "max_vaults_source": "config", "rate_limit_per_second": 50,
            "rate_limit_burst": 100, "registration_required": false,
            "registration_source": "config"
        })
    );
    assert_eq!(data["rate_limit"]["rejected_requests"], 0);
    assert!(data["rate_limit"]["since_ms"].as_u64().unwrap() > 0);
    assert_eq!(data.as_object().unwrap().len(), 7);
    for secret in [
        ADMIN,
        token.as_str(),
        "join_cbor",
        "token_hash",
        "cert",
        "database_url",
    ] {
        assert!(!data.to_string().contains(secret));
    }
    Ok(())
}

#[test]
fn admin_rejects_invalid_requests() -> TestResult {
    let server = Server::start(config())?;
    for suffix in ["?after=invalid", "?unknown=1"] {
        let response = server
            .http
            .get(url(&server, &format!("/admin/api/overview{suffix}")))
            .bearer_auth(ADMIN)
            .send()?;
        assert_private(&response);
        assert_eq!(code(response)?.1, ErrorCode::Invalid);
    }
    let response = server
        .http
        .post(url(&server, "/admin/api/overview"))
        .bearer_auth(ADMIN)
        .send()?;
    assert_private(&response);
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(response.headers().contains_key("allow"));

    Ok(())
}

#[test]
fn admin_page_and_assets_leave_the_api_rate_limit_untouched() -> TestResult {
    let server = Server::start(Config {
        rate_limit_per_second: 1,
        rate_limit_burst: 1,
        ..config()
    })?;
    let response = server.http.get(url(&server, "/admin")).send()?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.url().path(), "/admin/");
    assert_private(&response);
    let page = response.text()?;
    assert!(page.contains("src=\"admin.js\""));
    assert!(page.contains("href=\"admin.css\""));
    assert!(!page.contains(ADMIN));
    for (path, content_type) in [
        ("/admin/admin.js", "text/javascript; charset=utf-8"),
        ("/admin/owner-changes.js", "text/javascript; charset=utf-8"),
        ("/admin/vaults.js", "text/javascript; charset=utf-8"),
        ("/admin/admin.css", "text/css; charset=utf-8"),
    ] {
        let response = server.http.get(url(&server, path)).send()?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-type"], content_type);
        assert_private(&response);
        assert!(!response.text()?.contains(ADMIN));
    }
    let endpoint = url(&server, "/admin/api/overview");
    let unauthorized = server.http.get(&endpoint).send()?;
    assert_private(&unauthorized);
    assert_eq!(code(unauthorized)?.1, ErrorCode::Unauthorized);
    let limited = server.http.get(&endpoint).bearer_auth(ADMIN).send()?;
    assert_private(&limited);
    assert_eq!(code(limited)?.1, ErrorCode::RateLimited);
    Ok(())
}

#[test]
fn rate_limit_hits_count_rejections_across_sync_and_admin_routes() -> TestResult {
    let server = Server::start(Config {
        rate_limit_per_second: 1,
        rate_limit_burst: 1,
        trust_forwarded_for: true,
        ..config()
    })?;
    let initial = overview_from(&server, Some("192.0.2.1"))?;
    assert_eq!(initial["rate_limit"]["rejected_requests"], 0);
    let join_path = format!("/v1/vaults/{}/join", VaultId::new_random());
    for (path, ip, expected) in [
        (join_path.as_str(), "192.0.2.2", ErrorCode::NotFound),
        ("/admin/api/overview", "192.0.2.3", ErrorCode::Unauthorized),
    ] {
        let send = || {
            server
                .http
                .get(url(&server, path))
                .header("x-forwarded-for", ip)
                .send()
        };
        assert_eq!(code(send()?)?.1, expected);
        assert_eq!(code(send()?)?.1, ErrorCode::RateLimited);
    }
    let counted = overview_from(&server, Some("192.0.2.4"))?;
    assert_eq!(counted["rate_limit"]["rejected_requests"], 2);
    assert_eq!(
        counted["rate_limit"]["since_ms"],
        initial["rate_limit"]["since_ms"]
    );
    for path in [
        "/admin/",
        "/admin/admin.js",
        "/admin/owner-changes.js",
        "/admin/vaults.js",
        "/admin/quotas.js",
        "/admin/registration.js",
        "/admin/vault-limit.js",
        "/admin/device-limit.js",
        "/admin/storage-default.js",
        "/admin/admin.css",
        "/v1/health",
    ] {
        assert_eq!(
            server
                .http
                .get(url(&server, path))
                .header("x-forwarded-for", "192.0.2.2")
                .send()?
                .status(),
            StatusCode::OK
        );
    }
    let refreshed = overview_from(&server, Some("192.0.2.5"))?;
    assert_eq!(refreshed["rate_limit"], counted["rate_limit"]);
    Ok(())
}

#[test]
fn rate_limit_hits_reset_on_restart_without_losing_vaults() -> TestResult {
    let dir = tempfile::tempdir()?;
    let settings = || Config {
        database_url: dir.path().join("server.sqlite3").display().to_string(),
        rate_limit_per_second: 1,
        rate_limit_burst: 1,
        trust_forwarded_for: true,
        ..config()
    };
    let server = Server::start(settings())?;
    let vault = crate::support::Vault::new()?;
    assert_eq!(
        server.put_join(vault.id, &vault.join, None)?.status(),
        StatusCode::CREATED
    );
    let limited = server.http.get(server.vault_url(vault.id, "join")).send()?;
    assert_eq!(code(limited)?.1, ErrorCode::RateLimited);
    assert_eq!(
        overview_from(&server, Some("192.0.2.1"))?["rate_limit"]["rejected_requests"],
        1
    );
    drop(server);
    let restarted = Server::start(Config {
        rate_limit_per_second: 0,
        ..settings()
    })?;
    for _ in 0..3 {
        assert_eq!(
            restarted
                .http
                .get(restarted.vault_url(vault.id, "join"))
                .send()?
                .status(),
            StatusCode::OK
        );
    }
    let data = overview(&restarted)?;
    assert_eq!(data["rate_limit"]["rejected_requests"], 0);
    assert_eq!(data["totals"]["vaults"], 1);
    Ok(())
}

#[test]
fn overview_cursor_keeps_pages_bounded_and_totals_complete() -> TestResult {
    let server = Server::start(Config {
        rate_limit_per_second: 0,
        ..config()
    })?;
    let vault = crate::support::Vault::new()?;
    let mut ids = Vec::new();
    for _ in 0..103 {
        let id = VaultId::new_random();
        assert_eq!(
            server.put_join(id, &vault.join, None)?.status(),
            StatusCode::CREATED
        );
        ids.push(id.to_string());
    }
    ids.sort();
    let first = overview(&server)?;
    assert_eq!(first["vaults"].as_array().unwrap().len(), 100);
    assert_eq!(first["next_after"], ids[99]);
    let response = server
        .http
        .get(url(
            &server,
            &format!("/admin/api/overview?after={}", ids[99]),
        ))
        .bearer_auth(ADMIN)
        .send()?;
    assert_eq!(response.status(), StatusCode::OK);
    let second: Value = serde_json::from_slice(&response.bytes()?)?;
    assert_eq!(second["vaults"].as_array().unwrap().len(), 3);
    assert_eq!(second["next_after"], Value::Null);
    assert_eq!(first["totals"], second["totals"]);
    assert_eq!(first["rate_limit"], second["rate_limit"]);
    assert_eq!(first["totals"]["vaults"], 103);
    let actual: Vec<_> = first["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .chain(second["vaults"].as_array().unwrap())
        .map(|row| row["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(actual, ids);
    Ok(())
}
