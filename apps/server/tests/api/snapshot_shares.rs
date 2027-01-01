use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use base64ct::{Base64UrlUnpadded, Encoding as _};
use reqwest::{Client, StatusCode};
use rs_pass_crypto::{Purpose, SigningKey};
use rs_pass_model::ShareId;
use rs_pass_server::relay_policy::{Access, AccessPolicy, DirectoryMatch, MemberIdentity};
use rs_pass_sync_proto::server::sharing::{Issue, Operation, Parcel, Proof};
use rs_pass_sync_proto::server::{self as wire, Challenge, ChallengeRequest, Session};

use crate::support::{TestResult, Vault, memory_config};

#[derive(Debug, Default)]
struct Policy(AtomicBool);

impl AccessPolicy for Policy {
    fn allows(&self, _: Access) -> anyhow::Result<bool> {
        Ok(!self.0.load(Ordering::SeqCst))
    }

    fn discover(&self, _: MemberIdentity, _: &str) -> anyhow::Result<DirectoryMatch> {
        Ok(DirectoryMatch::Absent)
    }
}

async fn register(http: &Client, base: &str, vault: &Vault) -> TestResult<String> {
    let device = vault.device()?;
    let response = http
        .put(format!("{base}/join"))
        .header(wire::REGISTRATION_HEADER, "synthetic-embedded-credential")
        .body(vault.join.to_cbor()?)
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::CREATED);
    let response = http
        .post(format!("{base}/challenge"))
        .body(wire::encode(&ChallengeRequest {
            device_id: device.id,
        })?)
        .send()
        .await?
        .error_for_status()?;
    let challenge: Challenge = wire::decode(&response.bytes().await?)?;
    let response = http
        .post(format!("{base}/session"))
        .body(wire::encode(&device.answer(vault.id, &challenge, true))?)
        .send()
        .await?
        .error_for_status()?;
    let session: Session = wire::decode(&response.bytes().await?)?;
    Ok(Base64UrlUnpadded::encode_string(&session.token))
}

#[tokio::test]
async fn snapshot_http_scopes_management_and_applies_relay_suspension_to_delivery() -> TestResult {
    let policy = Arc::new(Policy::default());
    let (app, control) =
        rs_pass_server::relay_policy::open(memory_config(), policy.clone()).await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let task = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
    });
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let http = Client::builder()
        .no_proxy()
        .tls_backend_preconfigured(tls)
        .build()?;
    let owner = Vault::new()?;
    let other = Vault::new()?;
    let vault_url = |vault: &Vault| format!("{origin}/v1/vaults/{}", vault.id);
    let root = vault_url(&owner);
    let owner_token = register(&http, &root, &owner).await?;
    let other_token = register(&http, &vault_url(&other), &other).await?;
    let signing = SigningKey::generate()?;
    let id = ShareId::new_random();
    let issue = Issue {
        id,
        lifetime_ms: 60_000,
        verifier: signing.verifying_key().to_bytes(),
        parcel: Parcel {
            ciphertext: vec![7; 128],
            wrapped_key: None,
        },
        openings: 1,
        delay_ms: 0,
        escrow_signer: None,
    };
    let shares = format!("{root}/shares");
    let response = http
        .post(&shares)
        .bearer_auth(&owner_token)
        .body(wire::encode(&issue)?)
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::CREATED);
    let endpoint = format!("{shares}/{id}");
    let response = http
        .delete(&endpoint)
        .bearer_auth(other_token)
        .send()
        .await?;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let proof = wire::encode(&Proof(
        signing
            .sign(
                Purpose::ShareDelivery,
                &Operation::Open.message(owner.id, id),
            )
            .to_bytes(),
    ))?;
    let redeem = || {
        http.post(format!("{endpoint}/open"))
            .body(proof.clone())
            .send()
    };
    policy.0.store(true, Ordering::SeqCst);
    let blocked: reqwest::Response = redeem().await?;
    assert_eq!(blocked.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        blocked.headers()["x-rs-pass-error-code"],
        "SRV-SYNC-SRV-NOTFOUND"
    );
    let blocked = http.get(&shares).bearer_auth(&owner_token).send().await?;
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);

    policy.0.store(false, Ordering::SeqCst);
    let result: reqwest::Response = redeem().await?;
    assert_eq!(result.status(), StatusCode::OK);
    assert_eq!(result.headers()["cache-control"], "no-store");
    assert_eq!(
        wire::decode::<Parcel>(&result.bytes().await?)?.ciphertext,
        issue.parcel.ciphertext
    );
    let consumed: reqwest::Response = redeem().await?;
    assert_eq!(consumed.status(), StatusCode::NOT_FOUND);

    control.purge(owner.id).await?;
    let gone: reqwest::Response = redeem().await?;
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);
    task.abort();
    Ok(())
}
