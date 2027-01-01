//! `rs-pass mcp` against a stand-in desktop bridge: the agent connects under its MCP client
//! name, the command gets the values (environment, temp file), the agent sees them masked.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use rs_pass_bridge::{
    AgentValues, BridgeKey, Browser, BrowserFrame, Call, ErrorCode, Request, Response, key_path,
    listen, read_frame, write_frame,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

#[cfg(unix)]
mod eof;
#[cfg(unix)]
mod session;

const SECRET: &str = "tok-5f1e9a";
const FILE_SECRET: &str = "-----BEGIN KEY-----";

#[test]
fn run_with_secrets_injects_the_approved_value_and_masks_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = BridgeKey::load_or_create(&key_path(dir.path())).expect("key");
    let listener = listen(dir.path()).expect("listen");
    let desktop = std::thread::spawn(move || {
        let mut stream = listener.accept().expect("accept");
        let peer = rs_pass_bridge::accept_handshake(&mut stream, &key).expect("handshake");
        let frame = read_frame(&mut stream).expect("read").expect("frame");
        let request: Request = serde_json::from_slice(&frame).expect("request");
        let values = AgentValues {
            values: vec![
                Zeroizing::new(SECRET.to_owned()),
                Zeroizing::new(FILE_SECRET.to_owned()),
            ],
        };
        let reply = Response::encode_result(request.id, &values).expect("encode");
        write_frame(&mut stream, &reply).expect("reply");
        (peer, request.call)
    });

    let mut mcp = Command::new(assert_cmd::cargo::cargo_bin!("rs-pass"))
        .arg("mcp")
        .env("RS_PASS_DATA_DIR", dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let mut stdin = mcp.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(mcp.stdout.take().expect("stdout"));
    let mut send = |message: Value| writeln!(stdin, "{message}").expect("write");
    send(
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "test-agent", "version": "1"}
        }}),
    );
    send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    send(
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "run_with_secrets",
            "arguments": {
                "command": ["sh", "-c", "echo \"token=$TOKEN\"; cat \"$1\" >&2; exit 3", "sh", "{}"],
                "env": {"TOKEN": "rs-pass://-/CI/token"},
                "file": "rs-pass://-/CI/key"
            }
        }}),
    );
    let reply = loop {
        let mut line = String::new();
        assert!(stdout.read_line(&mut line).expect("read") > 0, "mcp exited");
        let message: Value = serde_json::from_str(&line).expect("json");
        if message["id"] == 2 {
            break message;
        }
    };
    drop(stdin);
    let _ = mcp.wait();

    let (peer, call) = desktop.join().expect("desktop");
    assert_eq!(
        (peer.origin.as_str(), peer.browser),
        ("test-agent", Browser::Agent)
    );
    let Call::AgentRun {
        command, inputs, ..
    } = call
    else {
        panic!("not agent_run: {call:?}");
    };
    let inputs: Vec<(Option<&str>, &str)> = inputs
        .iter()
        .map(|i| (i.name.as_deref(), i.reference.as_str()))
        .collect();
    assert_eq!(
        inputs,
        [
            (Some("TOKEN"), "rs-pass://-/CI/token"),
            (None, "rs-pass://-/CI/key")
        ]
    );
    assert_eq!(
        command,
        "sh -c 'echo \"token=$TOKEN\"; cat \"$1\" >&2; exit 3' sh {}"
    );

    let text = reply["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert!(
        !text.contains(SECRET) && !text.contains(FILE_SECRET),
        "{text}"
    );
    let outcome: Value = serde_json::from_str(text).expect("outcome");
    assert_eq!(outcome["stdout"], "token=********\n");
    assert_eq!(outcome["stderr"], "********");
    assert_eq!(outcome["exit_code"], 3);
}

#[test]
fn browser_fill_keeps_capabilities_and_values_out_of_the_agent_reply_without_retry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = BridgeKey::load_or_create(&key_path(dir.path())).expect("key");
    let listener = listen(dir.path()).expect("listen");
    let desktop = std::thread::spawn(move || {
        let mut stream = listener.accept().expect("accept");
        let peer = rs_pass_bridge::accept_handshake(&mut stream, &key).expect("handshake");
        let frame = read_frame(&mut stream).expect("read").expect("frame");
        let request: Request = serde_json::from_slice(&frame).expect("request");
        let reply = Response::encode_result(
            request.id,
            &json!({"status": "unknown", "ticket": "private-capability", "password": SECRET}),
        )
        .expect("encode");
        write_frame(&mut stream, &reply).expect("reply");
        assert!(
            read_frame(&mut stream)
                .expect("closed connection")
                .is_none()
        );
        (peer, request.call)
    });
    let (mut mcp, mut stdin, mut stdout) = start_mcp(dir.path());
    let arguments = json!({
        "item_id": "9de6715a-dcdc-43ab-a290-34305a333adf",
        "url": "https://bank.test/login?next=%2Faccount#password",
        "browser": "unsupported",
        "frame": {"id": 17, "url": "https://bank.test/embed?next=%2Faccount#password"},
    });
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "fill_in_browser", "arguments": arguments,
        }})
    )
    .expect("invalid call");
    let refused = read_reply(&mut stdout, 2);
    assert!(refused.get("error").is_some() || refused["result"]["isError"] == true);
    let mut arguments = arguments;
    arguments["browser"] = json!("safari");
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
            "name": "fill_in_browser", "arguments": arguments,
        }})
    )
    .expect("fill call");
    let reply = read_reply(&mut stdout, 3);
    let text = reply["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert_eq!(
        serde_json::from_str::<Value>(text).expect("result"),
        json!({"status": "unknown"})
    );
    drop(stdin);
    assert!(mcp.wait().expect("wait").success());
    let (peer, call) = desktop.join().expect("desktop");
    assert_eq!(
        (peer.origin.as_str(), peer.browser),
        ("test-agent", Browser::Agent)
    );
    assert_eq!(
        call,
        Call::AgentFillFrame {
            item_id: arguments["item_id"].as_str().expect("id").into(),
            url: arguments["url"].as_str().expect("url").into(),
            browser: Browser::Safari,
            frame: BrowserFrame {
                id: 17,
                url: arguments["frame"]["url"]
                    .as_str()
                    .expect("frame url")
                    .into(),
            },
        }
    );
}

#[test]
fn browser_fill_reports_unknown_when_the_desktop_loses_the_reply() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = BridgeKey::load_or_create(&key_path(dir.path())).expect("key");
    let listener = listen(dir.path()).expect("listen");
    let desktop = std::thread::spawn(move || {
        let mut stream = listener.accept().expect("accept");
        rs_pass_bridge::accept_handshake(&mut stream, &key).expect("handshake");
        let frame = read_frame(&mut stream).expect("read").expect("frame");
        let request: Request = serde_json::from_slice(&frame).expect("request");
        // The desktop may have delivered credentials before this connection closes.
        request.call
    });
    let (mut mcp, mut stdin, mut stdout) = start_mcp(dir.path());
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "fill_in_browser", "arguments": {
                "item_id": "9de6715a-dcdc-43ab-a290-34305a333adf",
                "url": "https://bank.test/login",
                "browser": "firefox",
            },
        }})
    )
    .expect("fill call");
    let reply = read_reply(&mut stdout, 2);
    let text = reply["result"]["content"][0]["text"]
        .as_str()
        .expect("text");
    assert_eq!(
        serde_json::from_str::<Value>(text).expect("result"),
        json!({"status": "unknown"})
    );
    drop(stdin);
    assert!(mcp.wait().expect("wait").success());
    assert!(matches!(
        desktop.join().expect("desktop"),
        Call::AgentFill {
            browser: Browser::Firefox,
            ..
        }
    ));
}

#[test]
fn iframe_fill_never_downgrades_to_top_level_on_an_older_desktop() {
    #[derive(serde::Deserialize)]
    #[serde(tag = "method", content = "params", rename_all = "snake_case")]
    enum LegacyCall {
        AgentFill {},
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let logs = dir.path().join("logs");
    std::fs::create_dir(&logs).expect("log dir");
    let log = logs.join("rs-pass-cli.log");
    let key = BridgeKey::load_or_create(&key_path(dir.path())).expect("key");
    let listener = listen(dir.path()).expect("listen");
    let desktop = std::thread::spawn(move || {
        let mut stream = listener.accept().expect("accept");
        rs_pass_bridge::accept_handshake(&mut stream, &key).expect("handshake");
        let frame = read_frame(&mut stream).expect("read").expect("frame");
        let raw: Value = serde_json::from_slice(&frame).expect("request JSON");
        assert_eq!(raw["method"], json!("agent_fill_frame"));
        assert!(serde_json::from_value::<LegacyCall>(raw.clone()).is_err());
        // Legacy serde ignores extra fields: adding frame to agent_fill would fill the top.
        let mut unsafe_old_shape = raw.clone();
        unsafe_old_shape["method"] = json!("agent_fill");
        assert!(serde_json::from_value::<LegacyCall>(unsafe_old_shape).is_ok());
        let id = raw["id"].as_u64().expect("request id");
        let reply = serde_json::to_vec(&Response::error(id, ErrorCode::InvalidRequest))
            .expect("error response");
        write_frame(&mut stream, &reply).expect("reply");
        assert!(
            read_frame(&mut stream)
                .expect("closed connection")
                .is_none()
        );
    });
    let (mut mcp, mut stdin, mut stdout) =
        start_backend_with_log(dir.path(), "desktop", Some(&log));
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "fill_in_browser", "arguments": {
                "item_id": "9de6715a-dcdc-43ab-a290-34305a333adf",
                "url": "https://bank.test/login", "browser": "chrome",
                "frame": {"id": 7, "url": "https://bank.test/embed"},
            },
        }})
    )
    .expect("iframe fill call");
    let reply = read_reply(&mut stdout, 2);
    assert_eq!(reply["result"]["isError"], json!(true));
    assert_eq!(
        reply["result"]["content"][0]["text"],
        json!("rs-pass refused the request as invalid.")
    );
    drop(stdin);
    assert!(mcp.wait().expect("wait").success());
    desktop.join().expect("desktop");
    let captured = std::fs::read_to_string(log).expect("log");
    let output = crate::bare()
        .args(["debug", "report"])
        .env("RS_PASS_DATA_DIR", dir.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report = String::from_utf8(output).expect("report");
    for text in [&captured, &report] {
        assert_eq!(text.matches("CLI-MCP-BRIDGE-INVALID").count(), 1);
        for value in [
            "bank.test",
            "test-agent",
            "9de6715a-dcdc-43ab-a290-34305a333adf",
            dir.path().to_str().expect("UTF-8 path"),
        ] {
            assert!(
                !text.contains(value),
                "private MCP request entered diagnostics"
            );
        }
    }
}

#[test]
fn browser_fill_schema_exposes_optional_exact_embedded_frame() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut mcp, mut stdin, mut stdout) = start_mcp(dir.path());
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    )
    .expect("tools list");
    let reply = read_reply(&mut stdout, 2);
    let tool = reply["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .find(|tool| tool["name"] == "fill_in_browser")
        .expect("fill tool");
    let schema = &tool["inputSchema"];
    assert!(schema["properties"].get("frame").is_some(), "{schema}");
    assert!(
        !schema["required"]
            .as_array()
            .expect("required")
            .contains(&json!("frame")),
        "{schema}"
    );
    let frame = &schema["$defs"]["FrameParams"];
    assert_eq!(frame["properties"]["id"]["minimum"], json!(1));
    assert_eq!(frame["properties"]["id"]["maximum"], json!(2_147_483_647));
    assert_eq!(frame["required"], json!(["id", "url"]));
    assert_eq!(frame["additionalProperties"], json!(false));
    drop(stdin);
    assert!(mcp.wait().expect("wait").success());
}

#[test]
fn browser_fill_refuses_invalid_frame_ids_and_shapes_before_contacting_desktop() {
    // There is no desktop: contacting it would produce status unknown, never a refusal.
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut mcp, mut stdin, mut stdout) = start_mcp(dir.path());
    let frames = [
        json!({"id": 0, "url": "https://bank.test/embed"}),
        json!({"id": 2_147_483_648_u32, "url": "https://bank.test/embed"}),
        json!({"id": -1, "url": "https://bank.test/embed"}),
        json!({"id": 4_294_967_296_u64, "url": "https://bank.test/embed"}),
        json!({"id": 1.5, "url": "https://bank.test/embed"}),
        json!({"id": 1}),
        json!({"id": 1, "url": "https://bank.test/embed", "fallback": true}),
    ];
    for (id, frame) in (2..).zip(frames) {
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
                "name": "fill_in_browser", "arguments": {
                    "item_id": "9de6715a-dcdc-43ab-a290-34305a333adf",
                    "url": "https://bank.test/login", "browser": "chrome", "frame": frame,
                },
            }})
        )
        .expect("invalid fill call");
        let reply = read_reply(&mut stdout, id);
        assert!(
            reply.get("error").is_some() || reply["result"]["isError"] == true,
            "{reply}"
        );
    }
    drop(stdin);
    assert!(mcp.wait().expect("wait").success());
}

fn start_mcp(dir: &std::path::Path) -> (Child, ChildStdin, BufReader<ChildStdout>) {
    start_backend(dir, "desktop")
}

fn start_backend(
    dir: &std::path::Path,
    backend: &str,
) -> (Child, ChildStdin, BufReader<ChildStdout>) {
    start_backend_with_log(dir, backend, None)
}

fn start_backend_with_log(
    dir: &std::path::Path,
    backend: &str,
    log: Option<&std::path::Path>,
) -> (Child, ChildStdin, BufReader<ChildStdout>) {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("rs-pass"));
    if let Some(log) = log {
        command
            .arg("--log-file")
            .arg(log)
            .env("RS_PASS_LOG", "debug");
    }
    let mut process = command
        .arg("mcp")
        .args(["--backend", backend])
        .env("RS_PASS_DATA_DIR", dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let mut stdin = process.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(process.stdout.take().expect("stdout"));
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "test-agent", "version": "1"},
        }})
    )
    .expect("initialize");
    read_reply(&mut stdout, 1);
    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .expect("initialized");
    (process, stdin, stdout)
}

fn read_reply(stdout: &mut impl BufRead, id: u64) -> Value {
    loop {
        let mut line = String::new();
        assert!(stdout.read_line(&mut line).expect("read") > 0, "mcp exited");
        let message: Value = serde_json::from_str(&line).expect("json");
        if message["id"] == id {
            return message;
        }
    }
}
