use std::path::Path;

use rs_pass_vault::{Error, Result, Role, Scope};

use super::{Accounts, CAPTURE_LOCK, Capture, PRIVATE, assert_events, io};

#[test]
fn server_join_preserves_membership_and_url_validation_without_logging_endpoints() -> Result<()> {
    let _lock = CAPTURE_LOCK.lock().expect("capture lock");
    let mut accounts = Accounts::new()?;
    let server = Server::start(&accounts.dir.path().join("private-server.db"))?;
    accounts.owner.sync_detach()?;
    let item = rs_pass_vault::new_login(
        "https://private-lifecycle-login.example",
        "private-user",
        PRIVATE,
        None,
        rs_pass_model::UrlRule::Domain,
    )
    .ok_or(Error::Format)?;
    accounts.owner.put(item)?;
    accounts.owner.sync_attach_server(&server.url, None)?;
    accounts.owner.sync_now()?;
    let path = accounts.dir.path().join("server-joined.rspass");
    let capture = Capture::default();
    let dispatch = capture.dispatch();
    tracing::dispatcher::with_default(&dispatch, || -> Result<()> {
        assert!(matches!(
            accounts.member.join_shared_server(
                &accounts.member_kek,
                &server.url,
                accounts.owner.id(),
                &path,
            ),
            Err(Error::NotMember)
        ));
        assert!(matches!(
            accounts.member.join_shared_server(
                &accounts.member_kek,
                "not-a-url-private-endpoint",
                accounts.owner.id(),
                &path,
            ),
            Err(Error::Sync(_))
        ));
        assert!(!path.exists());
        accounts
            .owner
            .share(accounts.member.member_key(), Role::Viewer)?;
        accounts.owner.sync_now()?;
        let joined = accounts.member.join_shared_server(
            &accounts.member_kek,
            &server.url,
            accounts.owner.id(),
            &path,
        )?;
        assert_eq!(joined.sync_server()?.as_deref(), Some(server.url.as_str()));
        let items = joined.list(Scope::All)?;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "private-lifecycle-login.example");
        assert!(
            joined
                .members()?
                .iter()
                .any(|entry| entry.me && entry.role == Role::Viewer)
        );
        Ok(())
    })?;
    let text = capture.text();
    assert_events(
        &text,
        &[
            ("join_shared_server", "started", None),
            ("join_shared_server", "failed", Some("not_member")),
            ("join_shared_server", "started", None),
            ("join_shared_server", "failed", Some("sync")),
            ("share", "started", None),
            ("share", "succeeded", None),
            ("join_shared_server", "started", None),
            ("join_shared_server", "succeeded", None),
        ],
    );
    accounts.assert_private(&text);
    assert!(!text.contains(&server.url));
    assert!(!text.contains("not-a-url-private-endpoint"));
    assert!(!text.contains("private-lifecycle-login.example"));
    assert!(!text.contains("private-user"));
    Ok(())
}

struct Server {
    url: String,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    fn start(database: &Path) -> Result<Self> {
        let config = rs_pass_server::Config {
            database_url: database.display().to_string(),
            ..rs_pass_server::Config::default()
        };
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(io)?;
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .map_err(io)?;
        let addr = listener.local_addr().map_err(io)?;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            runtime.block_on(async move {
                tokio::select! {
                    _ = rs_pass_server::serve(listener, config) => {}
                    _ = stopped => {}
                }
            });
        });
        Ok(Self {
            url: format!("http://{addr}"),
            stop: Some(stop),
            thread: Some(thread),
        })
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
