use std::time::Duration;

use reqwest::StatusCode;

use crate::support::{Server, TestResult, client, memory_config, vault_with_device};

#[test]
fn https_serves_api_with_configured_certificate() -> TestResult {
    let server = Server::start_tls(memory_config())?;
    let health = server.http.get(server.url("health")).send()?;
    assert_eq!(health.status(), StatusCode::OK);
    vault_with_device(&server)?;
    // The certificate is checked: a client without it as root is refused.
    let untrusted = client(rustls::RootCertStore::empty())?;
    assert!(untrusted.get(server.url("health")).send().is_err());
    // No plain HTTP on the TLS port.
    let plain = format!("http://{}/v1/health", server.addr);
    let response = server
        .http
        .get(plain)
        .timeout(Duration::from_secs(5))
        .send();
    assert!(response.is_err());
    // Liveness accepts the local self-signed certificate and stays silent even at trace level.
    let output = assert_cmd::cargo::cargo_bin_cmd!("rs-pass-server")
        .env_clear()
        .envs(std::env::var_os("SystemRoot").map(|root| ("SystemRoot", root)))
        .arg("healthcheck")
        .env("RUST_LOG", "trace")
        .env("RS_PASS_SERVER_LISTEN", server.addr.to_string())
        .env("RS_PASS_SERVER_TLS_CERT", "private-certificate.pem")
        .env("RS_PASS_SERVER_TLS_KEY", "private-key.pem")
        .assert()
        .success()
        .get_output()
        .clone();
    assert_eq!(output.stdout, [] as [u8; 0]);
    assert_eq!(output.stderr, [] as [u8; 0]);
    Ok(())
}
