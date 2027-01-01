use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nix::sys::stat::Mode;
use nix::unistd::mkfifo;
use rs_pass_bridge::{
    AgentValues, BridgeKey, Request, Response, Stream, key_path, listen, read_frame, write_frame,
};
use serde_json::json;
use zeroize::Zeroizing;

use super::start_mcp;

fn pending(
    input: &mut impl std::io::Write,
    id: u64,
    cwd: &Path,
    script: &str,
) -> anyhow::Result<()> {
    let call = json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
        "name":"run_with_secrets","arguments":{
            "command":["/bin/sh", script, "{}"], "cwd":cwd,
            "file":"rs-pass://-/Fixture/file","timeout_secs":60
        }
    }});
    writeln!(input, "{call}")?;
    Ok(())
}

fn approval(stream: &mut Stream) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let frame = read_frame(stream)?.expect("pending call");
    let request: Request = serde_json::from_slice(&frame)?;
    let values = AgentValues {
        values: vec![Zeroizing::new("test-file".into())],
    };
    Ok(Response::encode_result(request.id, &values)?)
}

#[test]
fn eof_ends_both_generations_and_rejects_late_approval() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let cwd = dir.path();
    let key = BridgeKey::load_or_create(&key_path(cwd))?;
    let listener = listen(cwd)?;
    let alive = cwd.join("alive");
    let release = cwd.join("release");
    for fifo in [&alive, &release] {
        mkfifo(fifo, Mode::S_IRUSR | Mode::S_IWUSR)?;
    }
    // Both generations keep fd 3 open. EOF proves that both exited without a release.
    let (send, events) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut pipe = File::open(alive).expect("event FIFO");
        for _ in 0..2 {
            send.send(pipe.read(&mut [0])).expect("event");
        }
    });
    let hold = OpenOptions::new().read(true).write(true).open(&release)?;
    std::fs::write(
        cwd.join("parent"),
        r#"exec 3>alive
printf '%s' "$1" >path
/bin/sh child <release &
wait
"#,
    )?;
    std::fs::write(cwd.join("child"), "printf x >&3\nread -r go\n")?;
    std::fs::write(cwd.join("late"), "printf started >started\n")?;
    let (mut mcp, mut input, _output) = start_mcp(cwd);
    pending(&mut input, 2, cwd, "parent")?;
    let mut stream = listener.accept()?;
    stream.set_recv_timeout(Some(Duration::from_secs(10)))?;
    rs_pass_bridge::accept_handshake(&mut stream, &key)?;
    let reply = approval(&mut stream)?;
    write_frame(&mut stream, &reply)?;
    assert_eq!(events.recv_timeout(Duration::from_secs(10))??, 1, "ready");
    let path = PathBuf::from(std::fs::read_to_string(cwd.join("path"))?);
    assert_eq!(std::fs::read(&path)?, b"test-file");

    pending(&mut input, 3, cwd, "late")?;
    let late = approval(&mut stream)?;
    let start = Instant::now();
    drop(input);
    let exited = events.recv_timeout(Duration::from_secs(10));
    let elapsed = start.elapsed();
    // Closing fd 3 puts the approval strictly after MCP observed EOF.
    let delivered = write_frame(&mut stream, &late);
    drop(hold);
    let status = mcp.wait()?;
    reader.join().expect("FIFO reader");
    assert_eq!(exited??, 0, "descendants retained the descriptor");
    assert!(elapsed < Duration::from_secs(4), "EOF waited {elapsed:?}");
    delivered?;
    assert!(status.success());
    assert!(!path.parent().expect("private directory").try_exists()?);
    assert!(!cwd.join("started").try_exists()?);
    Ok(())
}
