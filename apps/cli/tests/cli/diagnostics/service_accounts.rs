use super::*;

const NAME: &str = "private-machine-diagnostic-name";

#[test]
fn machine_lifecycle_events_are_opt_in_and_reach_reports_without_tokens_or_names() {
    let vault = Vault::init();
    let token_file = vault.dir.path().join("private-machine.token");
    let create = [
        "vault",
        "service-account",
        "create",
        "--name",
        NAME,
        "--token-file",
        arg(&token_file),
    ];
    let quiet = vault
        .cmd(&create, &[])
        .env_remove("RS_PASS_LOG")
        .assert()
        .code(1)
        .stdout("")
        .get_output()
        .clone();
    assert!(!stderr(&quiet).contains("service account operation"));
    assert!(!stderr(&quiet).contains("rs_pass_vault"));
    let logs = vault.dir.path().join("logs");
    std::fs::create_dir(&logs).expect("logs");
    let log = logs.join("rs-pass-cli.log");
    let create_code = "CLI-VAULT-VAULT-DETACHED";
    logged(&vault, &log, &create, &[])
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains(format!("[{create_code}]")));
    assert!(!token_file.exists());

    let server = Server::start(&vault.dir.path().join("private-server.db"));
    vault.out(&["add", "login", "--title", TITLE], &[ITEM_PASSWORD]);
    vault.out(&["sync", "attach", "--server", &server.url], &[]);
    logged(&vault, &log, &create, &[])
        .assert()
        .success()
        .stdout("");
    let token = std::fs::read_to_string(&token_file).expect("token");
    let account = rs_pass_vault::ServiceAccount::parse(&token).expect("account");
    let reference = format!("rs-pass://{}/Harbor%20Ledger/password", account.vaults()[0]);
    service_read(&vault, &log, &token_file, &reference)
        .assert()
        .success()
        .stdout(format!("{ITEM_PASSWORD}\n"));
    vault.out(&["vault", "service-account", "remove", NAME], &[]);
    let read_code = "CLI-SERVICE-VAULT-NOTMEMBER";
    service_read(&vault, &log, &token_file, &reference)
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains(format!("[{read_code}]")));
    let report = logged(&vault, &log, &["debug", "report"], &[])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(report).expect("report");
    let captured = std::fs::read_to_string(&log).expect("log");
    for text in [&captured, &report] {
        assert_events(text);
        for code in [create_code, read_code] {
            assert!(text.contains(code));
        }
        for private in [
            NAME,
            TITLE,
            ITEM_PASSWORD,
            PASSWORD,
            &vault.secret_key,
            token.trim(),
            &reference,
            &server.url,
            arg(vault.dir.path()),
        ] {
            assert!(!text.contains(private), "machine data entered diagnostics");
        }
    }
}

fn service_read(vault: &Vault, log: &Path, token: &Path, reference: &str) -> assert_cmd::Command {
    let mut command = crate::bare();
    command
        .args([
            "--log-file",
            arg(log),
            "service",
            "read",
            reference,
            "--token-file",
            arg(token),
        ])
        .env("RS_PASS_LOG", "debug")
        .env("RS_PASS_DATA_DIR", vault.dir.path());
    command
}

fn assert_events(text: &str) {
    let events: Vec<_> = text
        .lines()
        .filter_map(|line| line.split_once("rs_pass_vault::service::operation_log: "))
        .collect();
    let expected = [
        ("create", "started", None),
        ("create", "failed", Some("not_attached")),
        ("create", "started", None),
        ("create", "succeeded", None),
        ("open", "started", None),
        ("open", "succeeded", None),
        ("open", "started", None),
        ("open", "failed", Some("not_member")),
    ];
    assert_eq!(events.len(), expected.len(), "{text}");
    for ((prefix, fields), (operation, outcome, cause)) in events.into_iter().zip(expected) {
        assert!(
            prefix
                .trim_end()
                .ends_with(if cause.is_some() { "WARN" } else { "DEBUG" })
        );
        let cause = cause.map_or_else(String::new, |c| format!(" cause=\"{c}\""));
        assert_eq!(
            fields,
            format!("service account operation {outcome} operation=\"{operation}\"{cause}")
        );
    }
}

struct Server {
    url: String,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    fn start(database: &Path) -> Self {
        let config = rs_pass_server::Config {
            database_url: database.display().to_string(),
            ..rs_pass_server::Config::default()
        };
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .expect("listener");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            runtime.block_on(async move {
                tokio::select! {
                    _ = rs_pass_server::serve(listener, config) => {}
                    _ = stopped => {}
                }
            });
        });
        Self {
            url,
            stop: Some(stop),
            thread: Some(thread),
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            thread.join().expect("relay thread");
        }
    }
}
