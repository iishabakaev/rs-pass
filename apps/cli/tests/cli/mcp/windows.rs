//! The main CLI harness gates both MCP and SSH tests on Unix.
#![cfg(windows)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rs_pass_bridge::{
    AgentValues, BridgeKey, Request, Response, key_path, listen, read_frame, write_frame,
};
use serde_json::{Value, json};
use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};
use zeroize::Zeroizing;

#[path = "../ssh.rs"]
mod ssh;

const ROLE: &str = "MCP_TEST_ROLE";
const CASE: &str = "timeout_and_eof_end_both_generations";

#[test]
fn timeout_and_eof_end_both_generations() -> anyhow::Result<()> {
    match std::env::var(ROLE).as_deref() {
        Ok("desktop") => {
            scenario(true)?;
            scenario(false)?;
        }
        Ok("parent") => {
            let path = std::env::args_os().next_back().expect("file argument");
            let mut child = Command::new(std::env::current_exe()?)
                .args(["--exact", CASE])
                .env(ROLE, "child")
                .env("MCP_TEST_PARENT", std::process::id().to_string())
                .env("MCP_TEST_FILE", path)
                .spawn()?;
            child.wait()?;
        }
        Ok("child") => {
            let path = PathBuf::from(std::env::var_os("MCP_TEST_FILE").expect("file"));
            assert_eq!(std::fs::read(&path)?, b"test-file");
            assert_eq!(std::env::var("TOKEN")?, "test-value");
            eprintln!("discard this");
            let mut ready = TcpStream::connect(std::env::var("MCP_TEST_READY")?)?;
            let parent: u32 = std::env::var("MCP_TEST_PARENT")?.parse()?;
            writeln!(ready, "{}", json!([parent, std::process::id(), path]))?;
            ready.set_read_timeout(Some(Duration::from_secs(30)))?;
            let _ = ready.read(&mut [0]);
        }
        _ => {
            // The Windows bridge derives its pipe name from USERNAME, independent of data dir.
            assert!(
                Command::new(std::env::current_exe()?)
                    .args(["--exact", CASE])
                    .env("USERNAME", format!("mcp-test-{}", std::process::id()))
                    .env(ROLE, "desktop")
                    .status()?
                    .success()
            );
        }
    }
    Ok(())
}

fn scenario(timeout: bool) -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let key = BridgeKey::load_or_create(&key_path(dir.path()))?;
    let listener = listen(dir.path())?;
    let ready = TcpListener::bind("127.0.0.1:0")?;
    let mut mcp = Command::new(assert_cmd::cargo::cargo_bin!("rs-pass"))
        .arg("mcp")
        .env("RS_PASS_DATA_DIR", dir.path())
        .env(ROLE, "parent")
        .env("MCP_TEST_READY", ready.local_addr()?.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = mcp.stdin.take().expect("stdin");
    let mut output = BufReader::new(mcp.stdout.take().expect("stdout"));
    writeln!(
        input,
        "{}",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test-agent","version":"1"}
        }})
    )?;
    reply(&mut output, 1)?;
    writeln!(
        input,
        "{}",
        json!({"jsonrpc":"2.0","method":"notifications/initialized"})
    )?;
    // --skip passes the substituted filename through the Rust test harness.
    writeln!(
        input,
        "{}",
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{
            "name":"run_with_secrets","arguments":{
                "command":[std::env::current_exe()?,"--exact",CASE,"--nocapture","--skip","{}"],
                "env":{"TOKEN":"rs-pass://-/CI/token"},"file":"rs-pass://-/CI/key",
                "timeout_secs": if timeout { 4 } else { 60 }
            }
        }})
    )?;
    let mut stream = listener.accept()?;
    rs_pass_bridge::accept_handshake(&mut stream, &key)?;
    let frame = read_frame(&mut stream)?.expect("request");
    let request: Request = serde_json::from_slice(&frame)?;
    let values = AgentValues {
        values: vec![
            Zeroizing::new("test-value".into()),
            Zeroizing::new("test-file".into()),
        ],
    };
    write_frame(&mut stream, &Response::encode_result(request.id, &values)?)?;

    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = send.send(ready.accept());
    });
    let (signal, _) = receive.recv_timeout(Duration::from_secs(10))??;
    signal.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut line = String::new();
    BufReader::new(&signal).read_line(&mut line)?;
    let (parent, child, path): (u32, u32, PathBuf) = serde_json::from_str(&line)?;
    let processes = [watch(parent)?, watch(child)?];
    assert!(path.is_file());
    if timeout {
        let response = reply(&mut output, 2)?;
        let outcome: Value = serde_json::from_str(
            response["result"]["content"][0]["text"]
                .as_str()
                .expect("outcome"),
        )?;
        assert_eq!(outcome["timed_out"], true);
        assert_eq!(outcome["stdout"], "");
        assert_eq!(outcome["stderr"], "");
    }
    let mut input = Some(input);
    let start = Instant::now();
    if !timeout {
        drop(input.take());
    }
    for process in processes {
        assert_eq!(wait(&process, 10_000), WAIT_OBJECT_0);
    }
    let elapsed = start.elapsed();
    if timeout {
        assert!(!path.try_exists()?);
    }
    drop(input);
    assert!(mcp.wait()?.success());
    assert!(!path.try_exists()?);
    if !timeout {
        assert!(elapsed < Duration::from_secs(4), "EOF waited {elapsed:?}");
    }
    Ok(())
}

fn reply(reader: &mut impl BufRead, id: u32) -> anyhow::Result<Value> {
    loop {
        let mut line = String::new();
        anyhow::ensure!(reader.read_line(&mut line)? > 0, "MCP exited");
        let value: Value = serde_json::from_str(&line)?;
        if value["id"] == id {
            return Ok(value);
        }
    }
}

#[expect(unsafe_code, reason = "open a process for synchronization only")]
fn watch(pid: u32) -> std::io::Result<OwnedHandle> {
    // SAFETY: scalar inputs only, null on failure.
    let raw = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if raw.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: OpenProcess returned a fresh handle requiring CloseHandle.
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    assert_eq!(wait(&process, 0), WAIT_TIMEOUT);
    Ok(process)
}

#[expect(unsafe_code, reason = "wait on process handles without polling")]
fn wait(process: &OwnedHandle, millis: u32) -> u32 {
    // SAFETY: watch opened this live handle with SYNCHRONIZE and the borrow spans the wait.
    unsafe { WaitForSingleObject(process.as_raw_handle(), millis) }
}
